import * as cdk from "aws-cdk-lib";
import * as iam from "aws-cdk-lib/aws-iam";
import * as logs from "aws-cdk-lib/aws-logs";
import * as observabilityadmin from "aws-cdk-lib/aws-observabilityadmin";
import { Construct } from "constructs";

/**
 * TIME-BOXED PROOF OF CONCEPT — destroy after evaluation.
 *
 * Question: can CloudWatch's OCSF / S3 Tables (Iceberg) path replace Amazon
 * Security Lake as irone's data source? Security Lake still works, but has
 * shipped nothing new since Nov 2025 while AWS points CloudTrail Lake users at
 * CloudWatch instead.
 *
 * This stack creates a CloudWatch-managed CloudTrail delivery that CloudWatch
 * classifies as a recognised data source (the account's legacy trail ->
 * CloudWatch Logs delivery classifies as "Unknown" and died in 2019).
 *
 * Cost control: this is a *third* copy of management events (after the org
 * trail and Security Lake's service-linked channel), billed at $2.00/100k.
 * So it is limited to WRITE management events in us-west-2 only, with 3-day
 * log retention. Expected total: cents to ~$2 for a 3-day run.
 *
 * Only synthesised when IRONE_CW_POC=1, so routine `cdk deploy --all` never
 * touches it. Tear down with:
 *   IRONE_CW_POC=1 npx cdk destroy secdash-cloudwatch-poc
 *
 * Phase 2 exposes that feed as an Iceberg table via the CloudWatch -> S3 Tables
 * integration (managed table bucket `aws-cloudwatch`, namespace `logs`). The
 * data-source identifiers (aws_cloudtrail / management) were read back from
 * ListAggregateLogGroupSummaries — AWS does not document them. The integration
 * is free; S3 Tables retention follows the log group's 3-day retention.
 */
export class CloudWatchPocStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props?: cdk.StackProps) {
    super(scope, id, {
      ...props,
      description: "irone PoC: CloudTrail via CloudWatch OCSF/S3 Tables (time-boxed, destroy after)",
    });

    new observabilityadmin.CfnTelemetryRule(this, "CloudTrailWriteEvents", {
      ruleName: "irone-poc-cloudtrail-writes",
      rule: {
        resourceType: "AWS::CloudTrail",
        telemetryType: "Logs",
        regions: [this.region],
        destinationConfiguration: {
          destinationType: "cloud-watch-logs",
          retentionInDays: 3,
          cloudtrailParameters: {
            advancedEventSelectors: [
              {
                name: "management-writes-only",
                fieldSelectors: [
                  { field: "eventCategory", equalTo: ["Management"] },
                  { field: "readOnly", equalTo: ["false"] },
                ],
              },
            ],
          },
        },
      },
      tags: [
        { key: "project", value: "irone" },
        { key: "purpose", value: "time-boxed-poc" },
      ],
    });

    // ── Phase 2: S3 Tables (Iceberg) integration ──────────────────────
    // The telemetry rule delivers to this log group (name observed after the
    // phase 1 deploy; note: no leading slash).
    const logGroupArn = `arn:${this.partition}:logs:${this.region}:${this.account}:log-group:aws/cloudtrail/managementevents`;
    const logGroupArns = [logGroupArn, `${logGroupArn}:*`];

    // Service role CloudWatch Logs assumes to write into the managed table
    // bucket. Trust + permissions are scoped to the one log group, per
    // https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/s3-tables-integration.html
    const integrationRole = new iam.Role(this, "S3TablesIntegrationRole", {
      description: "irone PoC: lets CloudWatch Logs write the CloudTrail feed into S3 Tables",
      assumedBy: new iam.ServicePrincipal("logs.amazonaws.com", {
        conditions: {
          StringEquals: { "aws:SourceAccount": this.account },
          ArnLike: { "aws:SourceArn": logGroupArns },
        },
      }),
    });
    integrationRole.addToPolicy(
      new iam.PolicyStatement({
        actions: ["logs:integrateWithS3Table"],
        resources: logGroupArns,
        conditions: { StringEquals: { "aws:ResourceAccount": this.account } },
      }),
    );

    // Only the CloudTrail management feed — NOT "all data sources", which
    // would also push the 33 unclassified log groups into S3 Tables.
    const integration = new observabilityadmin.CfnS3TableIntegration(this, "S3TableIntegration", {
      roleArn: integrationRole.roleArn,
      encryption: { sseAlgorithm: "AES256" },
      logSources: [{ name: "aws_cloudtrail", type: "management" }],
      tags: [
        { key: "project", value: "irone" },
        { key: "purpose", value: "time-boxed-poc" },
      ],
    });
    // Role policy must exist before CloudWatch tries to use the role.
    integration.node.addDependency(integrationRole);

    new cdk.CfnOutput(this, "IntegrationArn", { value: integration.attrArn });

    // ── Phase 2b: CloudTrail -> OCSF at ingest ───────────────────────
    // Phase 2 produced a typed but RAW CloudTrail table (eventName,
    // userIdentity struct…), not OCSF. Test whether a parseToOCSF transformer
    // on the log group changes what lands in S3 Tables. OCSF 1.1 matches
    // Security Lake's v2 sources, which irone's rules are written against.
    new logs.CfnTransformer(this, "CloudTrailToOcsf", {
      logGroupIdentifier: "aws/cloudtrail/managementevents",
      transformerConfig: [
        { parseToOcsf: { eventSource: "CloudTrail", ocsfVersion: "V1.1" } },
      ],
    });
  }
}
