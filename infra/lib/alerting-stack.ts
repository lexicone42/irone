import * as cdk from "aws-cdk-lib";
import * as cloudwatch from "aws-cdk-lib/aws-cloudwatch";
import * as cwActions from "aws-cdk-lib/aws-cloudwatch-actions";
import * as events from "aws-cdk-lib/aws-events";
import * as targets from "aws-cdk-lib/aws-events-targets";
import * as iam from "aws-cdk-lib/aws-iam";
import * as sns from "aws-cdk-lib/aws-sns";
import * as subscriptions from "aws-cdk-lib/aws-sns-subscriptions";
import * as sqs from "aws-cdk-lib/aws-sqs";
import { Construct } from "constructs";
import { RustLambda } from "./constructs/rust-lambda.js";

export interface AlertingStackProps extends cdk.StackProps {
  readonly healthCacheTableName: string;
  /** Path to cargo-lambda output for irone-alerting (undefined = dummy). */
  readonly alertingLambdaCodePath?: string;
  /** S3 bucket for investigation artifacts. */
  readonly reportBucket?: string;
  /** Step Functions state machine ARN for investigation enrichment. */
  readonly investigationStateMachineArn?: string;
  /** DynamoDB table for investigation metadata. */
  readonly investigationsTableName?: string;
}

export class AlertingStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props: AlertingStackProps) {
    super(scope, id, {
      ...props,
      description: "Security Dashboards - Real-Time Alerting",
    });

    // --- SNS Topics ---
    const alertsTopic = new sns.Topic(this, "AlertsTopic", {
      topicName: "secdash-alerts",
      displayName: "Security Dashboards Alerts",
    });
    (
      alertsTopic.node.defaultChild as sns.CfnTopic
    ).overrideLogicalId("AlertsTopic3414BE91");

    const criticalAlertsTopic = new sns.Topic(this, "CriticalAlertsTopic", {
      topicName: "secdash-critical-alerts",
      displayName: "Security Dashboards Critical Alerts",
    });
    (
      criticalAlertsTopic.node.defaultChild as sns.CfnTopic
    ).overrideLogicalId("CriticalAlertsTopicF16F2E77");

    // Email subscriptions.
    //
    // CAUTION: CloudFormation creates these in `PendingConfirmation` state. AWS
    // deletes unconfirmed email subscriptions after 72 hours, but CloudFormation
    // still believes the resource exists — so a later `cdk deploy` will NOT
    // recreate it. That is exactly how both topics silently reached 0 subscribers.
    // If you redeploy this stack, confirm the emails within 3 days or re-subscribe
    // out of band.
    alertsTopic.addSubscription(
      new subscriptions.EmailSubscription("bryan.egan@gmail.com")
    );
    criticalAlertsTopic.addSubscription(
      new subscriptions.EmailSubscription("bryan.egan@gmail.com")
    );

    // --- Dead-letter queue for failed async alerting invocations ---
    //
    // RECONCILIATION NOTE (2026-08-01): this queue and the alarms below were
    // first created out-of-band via the CLI so monitoring went live immediately.
    // CloudFormation does not know about those resources yet.
    //   - The four alarms adopt cleanly: CFN uses PutMetricAlarm, which upserts.
    //   - This queue does NOT. CreateQueue is only idempotent when every
    //     attribute matches, so the first `cdk deploy` of this stack may fail
    //     with QueueNameExists.
    // If it does: delete the queue, wait 60s (SQS forbids recreating a queue
    // with the same name inside that window), then redeploy.
    const alertingDlq = new sqs.Queue(this, "AlertingDlq", {
      queueName: "secdash-alerting-dlq",
      retentionPeriod: cdk.Duration.days(14),
    });

    // --- Alerting Lambda ---
    const alertingLambda = new RustLambda(this, "Alerting", {
      logicalId: "AlertingFunction020026F9",
      codePath: props.alertingLambdaCodePath,
      functionName: "secdash-alerting",
      description: "irone alerting (Rust, EventBridge scheduled)",
      memorySize: 1024,
      timeout: 900,
      deadLetterQueue: alertingDlq,
      environment: {
        SECDASH_ALERTS_TOPIC_ARN: alertsTopic.topicArn,
        SECDASH_CRITICAL_ALERTS_TOPIC_ARN: criticalAlertsTopic.topicArn,
        SECDASH_HEALTH_CACHE_TABLE: props.healthCacheTableName,
        SECDASH_SECURITY_LAKE_DB: "amazon_security_lake_glue_db_us_west_2",
        SECDASH_USE_DIRECT_QUERY: "true",
        SECDASH_REGION: this.region,
        SECDASH_REPORT_BUCKET: props.reportBucket ?? "",
        SECDASH_INVESTIGATION_STATE_MACHINE_ARN: props.investigationStateMachineArn ?? "",
        SECDASH_INVESTIGATIONS_TABLE: props.investigationsTableName ?? "secdash_investigations",
        SECDASH_SECURITY_HUB_ENABLED: "true",
        SECDASH_ACCOUNT_ID: this.account,
        RUST_LOG: "info",
      },
    });

    // SNS publish permissions
    alertsTopic.grantPublish(alertingLambda.function);
    criticalAlertsTopic.grantPublish(alertingLambda.function);

    // DynamoDB read for health cache
    alertingLambda.function.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan"],
        resources: [
          `arn:aws:dynamodb:${this.region}:${this.account}:table/secdash_health_cache`,
        ],
      })
    );

    // DynamoDB read/write for investigation + detection run records
    alertingLambda.function.addToRolePolicy(
      new iam.PolicyStatement({
        actions: [
          "dynamodb:PutItem",
          "dynamodb:GetItem",
          "dynamodb:Query",
          "dynamodb:BatchWriteItem",
        ],
        resources: [
          `arn:aws:dynamodb:${this.region}:${this.account}:table/${props.investigationsTableName ?? "secdash_investigations"}`,
          `arn:aws:dynamodb:${this.region}:${this.account}:table/${props.investigationsTableName ?? "secdash_investigations"}/index/*`,
        ],
      })
    );

    // Security Lake: Athena, Glue, LakeFormation, S3 (same as health-checker)
    alertingLambda.function.addToRolePolicy(
      new iam.PolicyStatement({
        actions: [
          "athena:StartQueryExecution",
          "athena:GetQueryExecution",
          "athena:GetQueryResults",
          "athena:StopQueryExecution",
        ],
        resources: ["*"],
      })
    );
    alertingLambda.function.addToRolePolicy(
      new iam.PolicyStatement({
        actions: [
          "glue:GetCatalog",
          "glue:GetDatabase",
          "glue:GetDatabases",
          "glue:GetTable",
          "glue:GetTables",
        ],
        resources: ["*"],
      })
    );
    alertingLambda.function.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["lakeformation:GetDataAccess"],
        resources: ["*"],
      })
    );
    alertingLambda.function.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
        resources: [
          "arn:aws:s3:::aws-security-data-lake-*",
          "arn:aws:s3:::aws-security-data-lake-*/*",
          "arn:aws:s3:::aws-athena-query-results-*",
          "arn:aws:s3:::aws-athena-query-results-*/*",
        ],
      })
    );
    alertingLambda.function.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["sts:GetCallerIdentity"],
        resources: ["*"],
      })
    );

    // S3 write for investigation artifacts (detection_result.json, graph.json)
    if (props.reportBucket) {
      alertingLambda.function.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ["s3:PutObject"],
          resources: [`arn:aws:s3:::${props.reportBucket}/investigations/*`],
        })
      );
    }

    // Step Functions: start enrichment execution
    if (props.investigationStateMachineArn) {
      alertingLambda.function.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ["states:StartExecution"],
          resources: [props.investigationStateMachineArn],
        })
      );
    }

    // Security Hub: push detection findings
    alertingLambda.function.addToRolePolicy(
      new iam.PolicyStatement({
        actions: ["securityhub:BatchImportFindings"],
        resources: [
          `arn:aws:securityhub:${this.region}:${this.account}:product/${this.account}/default`,
          `arn:aws:securityhub:${this.region}::product/*/default`,
        ],
      })
    );

    // --- EventBridge Rules ---
    const detectionRule = new events.Rule(this, "DetectionCheckRule", {
      ruleName: "secdash-detection-check",
      schedule: events.Schedule.rate(cdk.Duration.minutes(60)),
      description: "Run detection rules against Security Lake",
    });
    detectionRule.addTarget(
      new targets.LambdaFunction(alertingLambda.function, {
        event: events.RuleTargetInput.fromObject({
          check_type: "detections",
        }),
        // EventBridge-side failures (delivery never reaches Lambda) are a
        // distinct failure mode from Lambda-side async failures, and need
        // their own DLQ wiring.
        deadLetterQueue: alertingDlq,
        retryAttempts: 2,
        maxEventAge: cdk.Duration.hours(1),
      })
    );
    (
      detectionRule.node.defaultChild as events.CfnRule
    ).overrideLogicalId("DetectionCheckRule5E5D5D75");

    const freshnessRule = new events.Rule(this, "FreshnessCheckRule", {
      ruleName: "secdash-freshness-check",
      schedule: events.Schedule.rate(cdk.Duration.minutes(15)),
      description: "Check Security Lake data source freshness",
    });
    freshnessRule.addTarget(
      new targets.LambdaFunction(alertingLambda.function, {
        event: events.RuleTargetInput.fromObject({
          check_type: "freshness",
          sources: [
            "cloud_trail_mgmt",
            "vpc_flow",
            "route53",
            "sh_findings",
            "lambda_execution",
          ],
        }),
      })
    );
    (
      freshnessRule.node.defaultChild as events.CfnRule
    ).overrideLogicalId("FreshnessCheckRule29BBB3A3");

    // --- Alarms ---
    // Everything routes to the critical topic; the account previously had a
    // single alarm total (RootAccountUsage), so irone ran unattended hourly
    // with nothing watching it.
    const alarmAction = new cwActions.SnsAction(criticalAlertsTopic);

    const errorAlarm = new cloudwatch.Alarm(this, "AlertingErrorsAlarm", {
      alarmName: "irone-alerting-errors",
      alarmDescription: "irone: secdash-alerting returned errors",
      metric: alertingLambda.function.metricErrors({
        period: cdk.Duration.hours(1),
        statistic: "Sum",
      }),
      threshold: 0,
      evaluationPeriods: 1,
      comparisonOperator:
        cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    errorAlarm.addAlarmAction(alarmAction);
    errorAlarm.addOkAction(alarmAction);

    // Watch the *rule*, not the function. Both DetectionCheckRule (24/day) and
    // FreshnessCheckRule (96/day) invoke the same Lambda, so a function-level
    // Invocations alarm cannot distinguish "detections stalled" from "all
    // quiet" — 96/day of freshness traffic would mask a dead detection path.
    const quietAlarm = new cloudwatch.Alarm(this, "DetectionPipelineQuietAlarm", {
      alarmName: "irone-detection-pipeline-quiet",
      alarmDescription:
        "irone: secdash-detection-check fired <20 times in 24h (expected 24). Detection pipeline stalled.",
      metric: new cloudwatch.Metric({
        namespace: "AWS/Events",
        metricName: "TriggeredRules",
        dimensionsMap: { RuleName: "secdash-detection-check" },
        period: cdk.Duration.days(1),
        statistic: "Sum",
      }),
      threshold: 20,
      evaluationPeriods: 1,
      comparisonOperator: cloudwatch.ComparisonOperator.LESS_THAN_THRESHOLD,
      treatMissingData: cloudwatch.TreatMissingData.BREACHING,
    });
    quietAlarm.addAlarmAction(alarmAction);
    quietAlarm.addOkAction(alarmAction);

    const durationAlarm = new cloudwatch.Alarm(this, "AlertingDurationAlarm", {
      alarmName: "irone-alerting-duration-high",
      alarmDescription:
        "irone: secdash-alerting p99 duration >720s (80% of the 900s timeout)",
      metric: alertingLambda.function.metricDuration({
        period: cdk.Duration.hours(1),
        statistic: "p99",
      }),
      threshold: 720_000,
      evaluationPeriods: 2,
      comparisonOperator:
        cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    durationAlarm.addAlarmAction(alarmAction);

    // A silent-degradation alarm, not a failure alarm. If IcebergConnector::new
    // fails, irone falls back to Athena and keeps returning *correct* results —
    // just 4-12x slower (route53 0.38s -> 1.48s, security-hub 0.61s -> 4.70s).
    // Nothing else surfaces that: no errors, no failed invocations, no changed
    // output. The EMF metric is emitted only on fallback, so missing data is
    // the healthy state.
    const fallbackAlarm = new cloudwatch.Alarm(this, "IcebergFallbackAlarm", {
      alarmName: "irone-iceberg-fallback",
      alarmDescription:
        "irone: a source fell back from direct Iceberg queries to Athena — correct but far slower",
      metric: new cloudwatch.Metric({
        namespace: "irone",
        metricName: "IcebergFallbacks",
        period: cdk.Duration.hours(1),
        statistic: "Sum",
      }),
      threshold: 0,
      evaluationPeriods: 1,
      comparisonOperator:
        cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    fallbackAlarm.addAlarmAction(alarmAction);
    fallbackAlarm.addOkAction(alarmAction);

    const dlqAlarm = new cloudwatch.Alarm(this, "AlertingDlqAlarm", {
      alarmName: "irone-alerting-dlq-not-empty",
      alarmDescription:
        "irone: messages in secdash-alerting-dlq — an async invocation failed all retries",
      metric: alertingDlq.metricApproximateNumberOfMessagesVisible({
        period: cdk.Duration.minutes(5),
        statistic: "Maximum",
      }),
      threshold: 0,
      evaluationPeriods: 1,
      comparisonOperator:
        cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    });
    dlqAlarm.addAlarmAction(alarmAction);

    // --- Outputs ---
    new cdk.CfnOutput(this, "AlertsTopicArn", {
      description: "SNS Topic ARN for all alerts",
      value: alertsTopic.topicArn,
      exportName: "secdash-alerting-AlertsTopicArn",
    });
    new cdk.CfnOutput(this, "CriticalTopicArn", {
      description: "SNS Topic ARN for critical alerts only",
      value: criticalAlertsTopic.topicArn,
      exportName: "secdash-alerting-CriticalTopicArn",
    });
    new cdk.CfnOutput(this, "AlertingFunctionArn", {
      description: "Alerting Lambda function ARN",
      value: alertingLambda.function.functionArn,
    });
  }
}
