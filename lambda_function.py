"""
AWS Security Audit Lambda Function
Main handler for coordinating security audits across AWS services
"""
import json
import boto3
import os
from datetime import datetime
from typing import Dict, List, Any
from audit_modules import ec2_auditor, rds_auditor, s3_auditor, iam_auditor, security_group_auditor

def lambda_handler(event, context):
    """
    Main Lambda handler for AWS security audits
    Triggers all audit modules and aggregates results
    """
    print(f"Starting AWS Security Audit at {datetime.utcnow().isoformat()}")

    # Initialize results structure
    audit_results = {
        'timestamp': datetime.utcnow().isoformat(),
        'audit_id': context.request_id if context else 'local-test',
        'findings': [],
        'summary': {
            'total_findings': 0,
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0,
            'info': 0
        },
        'services_audited': []
    }

    # Get target accounts (default to current account)
    accounts = event.get('accounts', [os.environ.get('AWS_ACCOUNT_ID', boto3.client('sts').get_caller_identity()['Account'])])

    try:
        # Run EC2 audits
        print("Running EC2 security audit...")
        ec2_findings = ec2_auditor.audit_ec2(accounts)
        audit_results['findings'].extend(ec2_findings)
        audit_results['services_audited'].append('EC2')

        # Run RDS audits
        print("Running RDS security audit...")
        rds_findings = rds_auditor.audit_rds(accounts)
        audit_results['findings'].extend(rds_findings)
        audit_results['services_audited'].append('RDS')

        # Run S3 audits
        print("Running S3 security audit...")
        s3_findings = s3_auditor.audit_s3(accounts)
        audit_results['findings'].extend(s3_findings)
        audit_results['services_audited'].append('S3')

        # Run IAM audits
        print("Running IAM security audit...")
        iam_findings = iam_auditor.audit_iam(accounts)
        audit_results['findings'].extend(iam_findings)
        audit_results['services_audited'].append('IAM')

        # Run Security Group audits
        print("Running Security Group audit...")
        sg_findings = security_group_auditor.audit_security_groups(accounts)
        audit_results['findings'].extend(sg_findings)
        audit_results['services_audited'].append('SecurityGroups')

        # Calculate summary statistics
        for finding in audit_results['findings']:
            severity = finding.get('severity', 'info').lower()
            audit_results['summary']['total_findings'] += 1
            audit_results['summary'][severity] = audit_results['summary'].get(severity, 0) + 1

        # Save results to S3
        if os.environ.get('RESULTS_BUCKET'):
            save_results_to_s3(audit_results)

        print(f"Audit completed. Total findings: {audit_results['summary']['total_findings']}")

        return {
            'statusCode': 200,
            'body': json.dumps(audit_results),
            'headers': {
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': '*'
            }
        }

    except Exception as e:
        print(f"Error during audit: {str(e)}")
        return {
            'statusCode': 500,
            'body': json.dumps({
                'error': str(e),
                'audit_results': audit_results
            }),
            'headers': {
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': '*'
            }
        }

def save_results_to_s3(results: Dict[str, Any]):
    """Save audit results to S3 bucket"""
    try:
        s3_client = boto3.client('s3')
        bucket = os.environ.get('RESULTS_BUCKET')
        timestamp = datetime.utcnow().strftime('%Y%m%d-%H%M%S')
        key = f"audit-results/{timestamp}-{results['audit_id']}.json"

        s3_client.put_object(
            Bucket=bucket,
            Key=key,
            Body=json.dumps(results, indent=2),
            ContentType='application/json'
        )
        print(f"Results saved to s3://{bucket}/{key}")

    except Exception as e:
        print(f"Error saving results to S3: {str(e)}")
