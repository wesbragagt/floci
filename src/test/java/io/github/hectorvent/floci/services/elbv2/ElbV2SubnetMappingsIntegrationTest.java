package io.github.hectorvent.floci.services.elbv2;

import io.github.hectorvent.floci.services.ec2.Ec2Service;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.Test;

import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItems;
import static org.hamcrest.Matchers.not;

/**
 * {@code CreateLoadBalancer} and {@code SetSubnets} accept subnets as
 * {@code SubnetMappings.member.N.SubnetId} as well as {@code Subnets.member.N}. The mapping
 * form is the one a caller has to use to pin an address per subnet, and the one the AWS load
 * balancer controller always sends; read only as {@code Subnets}, the load balancer ended up
 * with no subnets, so its {@code VpcId} and {@code AvailabilityZones} were empty and a
 * controller that discovers its load balancers by VPC could not find them.
 */
@QuarkusTest
class ElbV2SubnetMappingsIntegrationTest {

    private static final String AUTH = "AWS4-HMAC-SHA256 "
            + "Credential=test/20260904/us-east-1/elasticloadbalancing/aws4_request, "
            + "SignedHeaders=host, Signature=abc";

    private static final String SUBNET_A = Ec2Service.defaultSubnetId("us-east-1", "a");
    private static final String SUBNET_B = Ec2Service.defaultSubnetId("us-east-1", "b");
    private static final String SUBNET_C = Ec2Service.defaultSubnetId("us-east-1", "c");

    @Test
    void createLoadBalancerResolvesTheVpcAndZonesFromSubnetMappings() {
        String name = "sm-nlb-" + suffix();
        String arn = given()
                .formParam("Action", "CreateLoadBalancer")
                .formParam("Version", "2015-12-01")
                .formParam("Name", name)
                .formParam("Type", "network")
                .formParam("Scheme", "internet-facing")
                .formParam("SubnetMappings.member.1.SubnetId", SUBNET_A)
                .header("Authorization", AUTH)
        .when()
                .post("/")
        .then()
                .statusCode(200)
                .body("CreateLoadBalancerResponse.CreateLoadBalancerResult.LoadBalancers.member.VpcId",
                        not(equalTo("")))
                .body("CreateLoadBalancerResponse.CreateLoadBalancerResult.LoadBalancers.member"
                                + ".AvailabilityZones.member.SubnetId", equalTo(SUBNET_A))
                .extract()
                .path("CreateLoadBalancerResponse.CreateLoadBalancerResult.LoadBalancers.member.LoadBalancerArn");

        given()
                .formParam("Action", "DescribeLoadBalancers")
                .formParam("Version", "2015-12-01")
                .formParam("LoadBalancerArns.member.1", arn)
                .header("Authorization", AUTH)
        .when()
                .post("/")
        .then()
                .statusCode(200)
                .body("DescribeLoadBalancersResponse.DescribeLoadBalancersResult.LoadBalancers.member.VpcId",
                        not(equalTo("")))
                .body("DescribeLoadBalancersResponse.DescribeLoadBalancersResult.LoadBalancers.member"
                                + ".AvailabilityZones.member.SubnetId", equalTo(SUBNET_A));

        deleteLoadBalancer(arn);
    }

    @Test
    void anApplicationLoadBalancerStillNeedsTwoZonesInTheMappingForm() {
        String arn = given()
                .formParam("Action", "CreateLoadBalancer")
                .formParam("Version", "2015-12-01")
                .formParam("Name", "sm-alb-" + suffix())
                .formParam("Type", "application")
                .formParam("SubnetMappings.member.1.SubnetId", SUBNET_A)
                .formParam("SubnetMappings.member.2.SubnetId", SUBNET_B)
                .header("Authorization", AUTH)
        .when()
                .post("/")
        .then()
                .statusCode(200)
                .body("CreateLoadBalancerResponse.CreateLoadBalancerResult.LoadBalancers.member"
                                + ".AvailabilityZones.member.SubnetId", hasItems(SUBNET_A, SUBNET_B))
                .extract()
                .path("CreateLoadBalancerResponse.CreateLoadBalancerResult.LoadBalancers.member.LoadBalancerArn");

        // One zone is still rejected, so the mapping form goes through the same validation.
        given()
                .formParam("Action", "CreateLoadBalancer")
                .formParam("Version", "2015-12-01")
                .formParam("Name", "sm-alb-one-" + suffix())
                .formParam("Type", "application")
                .formParam("SubnetMappings.member.1.SubnetId", SUBNET_A)
                .header("Authorization", AUTH)
        .when()
                .post("/")
        .then()
                .statusCode(400)
                .body("ErrorResponse.Error.Code", equalTo("InvalidConfigurationRequest"));

        deleteLoadBalancer(arn);
    }

    @Test
    void setSubnetsAcceptsTheMappingForm() {
        String arn = given()
                .formParam("Action", "CreateLoadBalancer")
                .formParam("Version", "2015-12-01")
                .formParam("Name", "sm-set-" + suffix())
                .formParam("Type", "network")
                .formParam("SubnetMappings.member.1.SubnetId", SUBNET_A)
                .header("Authorization", AUTH)
        .when().post("/").then().statusCode(200).extract()
                .path("CreateLoadBalancerResponse.CreateLoadBalancerResult.LoadBalancers.member.LoadBalancerArn");

        given()
                .formParam("Action", "SetSubnets")
                .formParam("Version", "2015-12-01")
                .formParam("LoadBalancerArn", arn)
                .formParam("SubnetMappings.member.1.SubnetId", SUBNET_B)
                .formParam("SubnetMappings.member.2.SubnetId", SUBNET_C)
                .header("Authorization", AUTH)
        .when().post("/").then().statusCode(200);

        given()
                .formParam("Action", "DescribeLoadBalancers")
                .formParam("Version", "2015-12-01")
                .formParam("LoadBalancerArns.member.1", arn)
                .header("Authorization", AUTH)
        .when()
                .post("/")
        .then()
                .statusCode(200)
                .body("DescribeLoadBalancersResponse.DescribeLoadBalancersResult.LoadBalancers.member"
                                + ".AvailabilityZones.member.SubnetId", hasItems(SUBNET_B, SUBNET_C));

        deleteLoadBalancer(arn);
    }

    private static void deleteLoadBalancer(String arn) {
        given().formParam("Action", "DeleteLoadBalancer").formParam("Version", "2015-12-01")
                .formParam("LoadBalancerArn", arn)
                .header("Authorization", AUTH)
        .when().post("/").then().statusCode(200);
    }

    private static String suffix() {
        return UUID.randomUUID().toString().substring(0, 8);
    }
}
