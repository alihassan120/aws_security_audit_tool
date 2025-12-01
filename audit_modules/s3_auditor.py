"""
S3 Security Auditor
Checks for S3 security issues including public buckets, unencrypted buckets, etc.
"""
import boto3
import json
from typing import List, Dict, Any

def audit_s3(accounts: List[str]) -> List[Dict[str, Any]]:
    """
    Audit S3 buckets for security issues
    """
    findings = []
    s3_client = boto3.client('s3')

    try:
        # Get all buckets
        buckets = s3_client.list_buckets()['Buckets']

        for bucket in buckets:
            bucket_name = bucket['Name']

            # Audit each bucket
            findings.extend(audit_bucket(s3_client, bucket_name))

    except Exception as e:
        findings.append({
            'service': 'S3',
            'resource': 'N/A',
            'severity': 'high',
            'finding_type': 'audit_error',
            'title': 'Error during S3 audit',
            'description': str(e),
            'recommendation': 'Check Lambda IAM permissions for S3'
        })

    return findings

def audit_bucket(s3_client, bucket_name: str) -> List[Dict[str, Any]]:
    """Audit a single S3 bucket"""
    findings = []

    try:
        # Get bucket location
        try:
            location = s3_client.get_bucket_location(Bucket=bucket_name)
            region = location['LocationConstraint'] or 'us-east-1'
        except Exception:
            region = 'unknown'

        # Check public access block configuration
        try:
            public_access_block = s3_client.get_public_access_block(Bucket=bucket_name)
            config = public_access_block['PublicAccessBlockConfiguration']

            if not all([
                config.get('BlockPublicAcls', False),
                config.get('IgnorePublicAcls', False),
                config.get('BlockPublicPolicy', False),
                config.get('RestrictPublicBuckets', False)
            ]):
                findings.append({
                    'service': 'S3',
                    'resource': bucket_name,
                    'resource_type': 'Bucket',
                    'region': region,
                    'severity': 'high',
                    'finding_type': 'public_access_not_blocked',
                    'title': 'S3 bucket public access not fully blocked',
                    'description': f'Bucket {bucket_name} does not have all public access block settings enabled',
                    'recommendation': 'Enable all public access block settings unless public access is specifically required',
                    'details': {
                        'bucket': bucket_name,
                        'public_access_block_config': config
                    }
                })
        except s3_client.exceptions.NoSuchPublicAccessBlockConfiguration:
            findings.append({
                'service': 'S3',
                'resource': bucket_name,
                'resource_type': 'Bucket',
                'region': region,
                'severity': 'high',
                'finding_type': 'no_public_access_block',
                'title': 'S3 bucket has no public access block configuration',
                'description': f'Bucket {bucket_name} does not have public access block configuration',
                'recommendation': 'Configure public access block settings to prevent accidental public exposure',
                'details': {
                    'bucket': bucket_name
                }
            })
        except Exception as e:
            print(f"Error checking public access block for {bucket_name}: {str(e)}")

        # Check bucket ACL
        try:
            acl = s3_client.get_bucket_acl(Bucket=bucket_name)
            for grant in acl.get('Grants', []):
                grantee = grant.get('Grantee', {})
                if grantee.get('Type') == 'Group':
                    uri = grantee.get('URI', '')
                    if 'AllUsers' in uri or 'AuthenticatedUsers' in uri:
                        findings.append({
                            'service': 'S3',
                            'resource': bucket_name,
                            'resource_type': 'Bucket',
                            'region': region,
                            'severity': 'critical',
                            'finding_type': 'public_acl',
                            'title': 'S3 bucket has public ACL',
                            'description': f'Bucket {bucket_name} grants {grant.get("Permission")} to {"all users" if "AllUsers" in uri else "authenticated users"}',
                            'recommendation': 'Remove public ACL grants immediately',
                            'details': {
                                'bucket': bucket_name,
                                'grantee': uri,
                                'permission': grant.get('Permission')
                            }
                        })
        except Exception as e:
            print(f"Error checking ACL for {bucket_name}: {str(e)}")

        # Check bucket policy
        try:
            policy = s3_client.get_bucket_policy(Bucket=bucket_name)
            policy_doc = json.loads(policy['Policy'])

            for statement in policy_doc.get('Statement', []):
                if statement.get('Effect') == 'Allow':
                    principal = statement.get('Principal', {})

                    # Check for public access
                    if principal == '*' or principal.get('AWS') == '*':
                        findings.append({
                            'service': 'S3',
                            'resource': bucket_name,
                            'resource_type': 'Bucket',
                            'region': region,
                            'severity': 'critical',
                            'finding_type': 'public_policy',
                            'title': 'S3 bucket has public bucket policy',
                            'description': f'Bucket {bucket_name} has a policy allowing public access',
                            'recommendation': 'Restrict bucket policy to specific principals',
                            'details': {
                                'bucket': bucket_name,
                                'statement': statement
                            }
                        })
        except s3_client.exceptions.NoSuchBucketPolicy:
            pass  # No policy is fine
        except Exception as e:
            print(f"Error checking policy for {bucket_name}: {str(e)}")

        # Check bucket encryption
        try:
            encryption = s3_client.get_bucket_encryption(Bucket=bucket_name)
        except s3_client.exceptions.ServerSideEncryptionConfigurationNotFoundError:
            findings.append({
                'service': 'S3',
                'resource': bucket_name,
                'resource_type': 'Bucket',
                'region': region,
                'severity': 'high',
                'finding_type': 'no_encryption',
                'title': 'S3 bucket has no default encryption',
                'description': f'Bucket {bucket_name} does not have default encryption enabled',
                'recommendation': 'Enable default encryption (AES-256 or KMS) for all S3 buckets',
                'details': {
                    'bucket': bucket_name
                }
            })
        except Exception as e:
            print(f"Error checking encryption for {bucket_name}: {str(e)}")

        # Check bucket versioning
        try:
            versioning = s3_client.get_bucket_versioning(Bucket=bucket_name)
            if versioning.get('Status') != 'Enabled':
                findings.append({
                    'service': 'S3',
                    'resource': bucket_name,
                    'resource_type': 'Bucket',
                    'region': region,
                    'severity': 'medium',
                    'finding_type': 'no_versioning',
                    'title': 'S3 bucket versioning not enabled',
                    'description': f'Bucket {bucket_name} does not have versioning enabled',
                    'recommendation': 'Enable versioning to protect against accidental deletion and allow recovery',
                    'details': {
                        'bucket': bucket_name,
                        'versioning_status': versioning.get('Status', 'Disabled')
                    }
                })
        except Exception as e:
            print(f"Error checking versioning for {bucket_name}: {str(e)}")

        # Check bucket logging
        try:
            logging = s3_client.get_bucket_logging(Bucket=bucket_name)
            if not logging.get('LoggingEnabled'):
                findings.append({
                    'service': 'S3',
                    'resource': bucket_name,
                    'resource_type': 'Bucket',
                    'region': region,
                    'severity': 'low',
                    'finding_type': 'no_logging',
                    'title': 'S3 bucket logging not enabled',
                    'description': f'Bucket {bucket_name} does not have access logging enabled',
                    'recommendation': 'Enable S3 access logging for audit and compliance purposes',
                    'details': {
                        'bucket': bucket_name
                    }
                })
        except Exception as e:
            print(f"Error checking logging for {bucket_name}: {str(e)}")

        # Check bucket lifecycle policies
        try:
            lifecycle = s3_client.get_bucket_lifecycle_configuration(Bucket=bucket_name)
        except s3_client.exceptions.NoSuchLifecycleConfiguration:
            findings.append({
                'service': 'S3',
                'resource': bucket_name,
                'resource_type': 'Bucket',
                'region': region,
                'severity': 'info',
                'finding_type': 'no_lifecycle_policy',
                'title': 'S3 bucket has no lifecycle policy',
                'description': f'Bucket {bucket_name} does not have lifecycle policies configured',
                'recommendation': 'Consider configuring lifecycle policies to optimize costs',
                'details': {
                    'bucket': bucket_name
                }
            })
        except Exception as e:
            print(f"Error checking lifecycle for {bucket_name}: {str(e)}")

        # Check for MFA Delete
        try:
            versioning = s3_client.get_bucket_versioning(Bucket=bucket_name)
            if versioning.get('Status') == 'Enabled' and versioning.get('MFADelete') != 'Enabled':
                findings.append({
                    'service': 'S3',
                    'resource': bucket_name,
                    'resource_type': 'Bucket',
                    'region': region,
                    'severity': 'low',
                    'finding_type': 'no_mfa_delete',
                    'title': 'S3 bucket MFA Delete not enabled',
                    'description': f'Bucket {bucket_name} has versioning enabled but not MFA Delete',
                    'recommendation': 'Enable MFA Delete for critical buckets to prevent accidental or malicious deletion',
                    'details': {
                        'bucket': bucket_name
                    }
                })
        except Exception as e:
            print(f"Error checking MFA delete for {bucket_name}: {str(e)}")

        # Check bucket replication
        try:
            replication = s3_client.get_bucket_replication(Bucket=bucket_name)
        except s3_client.exceptions.ReplicationConfigurationNotFoundError:
            # Only flag as info for versioned buckets
            try:
                versioning = s3_client.get_bucket_versioning(Bucket=bucket_name)
                if versioning.get('Status') == 'Enabled':
                    findings.append({
                        'service': 'S3',
                        'resource': bucket_name,
                        'resource_type': 'Bucket',
                        'region': region,
                        'severity': 'info',
                        'finding_type': 'no_replication',
                        'title': 'S3 bucket has no replication configured',
                        'description': f'Bucket {bucket_name} has versioning but no cross-region replication',
                        'recommendation': 'Consider configuring replication for disaster recovery',
                        'details': {
                            'bucket': bucket_name
                        }
                    })
            except:
                pass
        except Exception as e:
            print(f"Error checking replication for {bucket_name}: {str(e)}")

        # Check for object lock
        try:
            object_lock = s3_client.get_object_lock_configuration(Bucket=bucket_name)
        except s3_client.exceptions.ObjectLockConfigurationNotFoundError:
            # This is informational only
            pass
        except Exception as e:
            print(f"Error checking object lock for {bucket_name}: {str(e)}")

    except Exception as e:
        print(f"Error auditing bucket {bucket_name}: {str(e)}")

    return findings
