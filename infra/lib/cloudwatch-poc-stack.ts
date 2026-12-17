import * as cdk from "aws-cdk-lib";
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
 * Phase 2 (S3 Tables integration) is added once the data-source name/type that
 * CloudWatch assigns to this feed can be read back from the API rather than
 * guessed — AWS does not document the CloudTrail identifiers.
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
  }
}
