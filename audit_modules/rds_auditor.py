"""
RDS Security Auditor
Checks for RDS security issues including public databases, unencrypted databases, etc.
"""
import boto3
from typing import List, Dict, Any
from datetime import datetime, timedelta

def audit_rds(accounts: List[str]) -> List[Dict[str, Any]]:
    """
    Audit RDS instances for security issues
    """
    findings = []
    rds_client = boto3.client('rds')

    try:
        # Get all regions
        ec2_client = boto3.client('ec2')
        regions = [region['RegionName'] for region in ec2_client.describe_regions()['Regions']]

        for region in regions:
            regional_client = boto3.client('rds', region_name=region)

            # Audit DB instances
            findings.extend(audit_db_instances(regional_client, region))

            # Audit DB snapshots
            findings.extend(audit_db_snapshots(regional_client, region))

            # Audit DB clusters (Aurora)
            findings.extend(audit_db_clusters(regional_client, region))

    except Exception as e:
        findings.append({
            'service': 'RDS',
            'resource': 'N/A',
            'severity': 'high',
            'finding_type': 'audit_error',
            'title': 'Error during RDS audit',
            'description': str(e),
            'recommendation': 'Check Lambda IAM permissions for RDS'
        })

    return findings

def audit_db_instances(rds_client, region: str) -> List[Dict[str, Any]]:
    """Audit RDS DB instances"""
    findings = []

    try:
        paginator = rds_client.get_paginator('describe_db_instances')
        for page in paginator.paginate():
            for db in page['DBInstances']:
                db_id = db['DBInstanceIdentifier']
                db_engine = db.get('Engine', 'unknown')

                # Check for publicly accessible databases
                if db.get('PubliclyAccessible', False):
                    findings.append({
                        'service': 'RDS',
                        'resource': db_id,
                        'resource_type': 'DBInstance',
                        'region': region,
                        'severity': 'critical',
                        'finding_type': 'public_database',
                        'title': 'RDS instance is publicly accessible',
                        'description': f'Database {db_id} ({db_engine}) is configured as publicly accessible',
                        'recommendation': 'Disable public accessibility and use VPN or AWS PrivateLink to access the database',
                        'details': {
                            'db_instance': db_id,
                            'engine': db_engine,
                            'endpoint': db.get('Endpoint', {}).get('Address'),
                            'vpc_id': db.get('DBSubnetGroup', {}).get('VpcId')
                        }
                    })

                # Check for unencrypted databases
                if not db.get('StorageEncrypted', False):
                    findings.append({
                        'service': 'RDS',
                        'resource': db_id,
                        'resource_type': 'DBInstance',
                        'region': region,
                        'severity': 'high',
                        'finding_type': 'unencrypted_database',
                        'title': 'RDS instance is not encrypted',
                        'description': f'Database {db_id} ({db_engine}) does not have encryption at rest enabled',
                        'recommendation': 'Enable encryption for all RDS instances to protect data at rest',
                        'details': {
                            'db_instance': db_id,
                            'engine': db_engine
                        }
                    })

                # Check for automatic backups
                if db.get('BackupRetentionPeriod', 0) == 0:
                    findings.append({
                        'service': 'RDS',
                        'resource': db_id,
                        'resource_type': 'DBInstance',
                        'region': region,
                        'severity': 'medium',
                        'finding_type': 'no_backups',
                        'title': 'RDS instance has no automatic backups',
                        'description': f'Database {db_id} does not have automatic backups enabled',
                        'recommendation': 'Enable automatic backups with appropriate retention period',
                        'details': {
                            'db_instance': db_id,
                            'backup_retention_period': db.get('BackupRetentionPeriod', 0)
                        }
                    })
                elif db.get('BackupRetentionPeriod', 0) < 7:
                    findings.append({
                        'service': 'RDS',
                        'resource': db_id,
                        'resource_type': 'DBInstance',
                        'region': region,
                        'severity': 'low',
                        'finding_type': 'short_backup_retention',
                        'title': 'RDS instance has short backup retention',
                        'description': f'Database {db_id} has backup retention period of only {db.get("BackupRetentionPeriod")} days',
                        'recommendation': 'Consider increasing backup retention period to at least 7 days',
                        'details': {
                            'db_instance': db_id,
                            'backup_retention_period': db.get('BackupRetentionPeriod')
                        }
                    })

                # Check for minor version auto-upgrade
                if not db.get('AutoMinorVersionUpgrade', False):
                    findings.append({
                        'service': 'RDS',
                        'resource': db_id,
                        'resource_type': 'DBInstance',
                        'region': region,
                        'severity': 'low',
                        'finding_type': 'no_auto_upgrade',
                        'title': 'Auto minor version upgrade disabled',
                        'description': f'Database {db_id} does not have automatic minor version upgrades enabled',
                        'recommendation': 'Enable auto minor version upgrade to receive security patches automatically',
                        'details': {
                            'db_instance': db_id,
                            'engine_version': db.get('EngineVersion')
                        }
                    })

                # Check for Multi-AZ
                if not db.get('MultiAZ', False) and db.get('DBInstanceStatus') == 'available':
                    findings.append({
                        'service': 'RDS',
                        'resource': db_id,
                        'resource_type': 'DBInstance',
                        'region': region,
                        'severity': 'medium',
                        'finding_type': 'no_multi_az',
                        'title': 'RDS instance not configured for Multi-AZ',
                        'description': f'Database {db_id} is not configured for Multi-AZ deployment',
                        'recommendation': 'Enable Multi-AZ for production databases to improve availability',
                        'details': {
                            'db_instance': db_id,
                            'availability_zone': db.get('AvailabilityZone')
                        }
                    })

                # Check for deletion protection
                if not db.get('DeletionProtection', False):
                    findings.append({
                        'service': 'RDS',
                        'resource': db_id,
                        'resource_type': 'DBInstance',
                        'region': region,
                        'severity': 'medium',
                        'finding_type': 'no_deletion_protection',
                        'title': 'RDS instance has no deletion protection',
                        'description': f'Database {db_id} does not have deletion protection enabled',
                        'recommendation': 'Enable deletion protection for production databases',
                        'details': {
                            'db_instance': db_id
                        }
                    })

                # Check for enhanced monitoring
                if db.get('EnhancedMonitoringResourceArn') is None:
                    findings.append({
                        'service': 'RDS',
                        'resource': db_id,
                        'resource_type': 'DBInstance',
                        'region': region,
                        'severity': 'info',
                        'finding_type': 'no_enhanced_monitoring',
                        'title': 'Enhanced monitoring not enabled',
                        'description': f'Database {db_id} does not have enhanced monitoring enabled',
                        'recommendation': 'Enable enhanced monitoring for better visibility into database performance',
                        'details': {
                            'db_instance': db_id
                        }
                    })

                # Check for old database engine versions (simplified check)
                engine_version = db.get('EngineVersion', '')
                if engine_version:
                    # This is a simplified check - in production, you'd want to compare against known EOL versions
                    major_version = engine_version.split('.')[0]
                    if db_engine == 'postgres' and int(major_version) < 12:
                        findings.append({
                            'service': 'RDS',
                            'resource': db_id,
                            'resource_type': 'DBInstance',
                            'region': region,
                            'severity': 'medium',
                            'finding_type': 'old_engine_version',
                            'title': 'RDS instance running old engine version',
                            'description': f'Database {db_id} is running {db_engine} version {engine_version}',
                            'recommendation': 'Upgrade to a newer engine version to receive security updates',
                            'details': {
                                'db_instance': db_id,
                                'engine': db_engine,
                                'engine_version': engine_version
                            }
                        })

    except Exception as e:
        print(f"Error auditing RDS instances in {region}: {str(e)}")

    return findings

def audit_db_snapshots(rds_client, region: str) -> List[Dict[str, Any]]:
    """Audit RDS snapshots"""
    findings = []

    try:
        paginator = rds_client.get_paginator('describe_db_snapshots')
        for page in paginator.paginate():
            for snapshot in page['DBSnapshots']:
                snapshot_id = snapshot['DBSnapshotIdentifier']

                # Check for public snapshots
                try:
                    attrs = rds_client.describe_db_snapshot_attributes(
                        DBSnapshotIdentifier=snapshot_id
                    )

                    for attr in attrs['DBSnapshotAttributesResult']['DBSnapshotAttributes']:
                        if attr['AttributeName'] == 'restore' and 'all' in attr.get('AttributeValues', []):
                            findings.append({
                                'service': 'RDS',
                                'resource': snapshot_id,
                                'resource_type': 'DBSnapshot',
                                'region': region,
                                'severity': 'critical',
                                'finding_type': 'public_snapshot',
                                'title': 'RDS snapshot is public',
                                'description': f'Snapshot {snapshot_id} is publicly accessible',
                                'recommendation': 'Remove public access immediately and review what data may have been exposed',
                                'details': {
                                    'snapshot_id': snapshot_id,
                                    'db_instance': snapshot.get('DBInstanceIdentifier'),
                                    'encrypted': snapshot.get('Encrypted', False)
                                }
                            })
                except Exception:
                    pass

                # Check for unencrypted snapshots
                if not snapshot.get('Encrypted', False):
                    findings.append({
                        'service': 'RDS',
                        'resource': snapshot_id,
                        'resource_type': 'DBSnapshot',
                        'region': region,
                        'severity': 'medium',
                        'finding_type': 'unencrypted_snapshot',
                        'title': 'Unencrypted RDS snapshot',
                        'description': f'Snapshot {snapshot_id} is not encrypted',
                        'recommendation': 'Use encrypted databases to ensure snapshots are encrypted',
                        'details': {
                            'snapshot_id': snapshot_id,
                            'db_instance': snapshot.get('DBInstanceIdentifier')
                        }
                    })

    except Exception as e:
        print(f"Error auditing RDS snapshots in {region}: {str(e)}")

    return findings

def audit_db_clusters(rds_client, region: str) -> List[Dict[str, Any]]:
    """Audit RDS DB clusters (Aurora)"""
    findings = []

    try:
        paginator = rds_client.get_paginator('describe_db_clusters')
        for page in paginator.paginate():
            for cluster in page['DBClusters']:
                cluster_id = cluster['DBClusterIdentifier']
                engine = cluster.get('Engine', 'unknown')

                # Check for unencrypted clusters
                if not cluster.get('StorageEncrypted', False):
                    findings.append({
                        'service': 'RDS',
                        'resource': cluster_id,
                        'resource_type': 'DBCluster',
                        'region': region,
                        'severity': 'high',
                        'finding_type': 'unencrypted_cluster',
                        'title': 'RDS cluster is not encrypted',
                        'description': f'Cluster {cluster_id} ({engine}) does not have encryption at rest enabled',
                        'recommendation': 'Enable encryption for all RDS clusters',
                        'details': {
                            'cluster_id': cluster_id,
                            'engine': engine
                        }
                    })

                # Check for backup retention
                if cluster.get('BackupRetentionPeriod', 0) < 7:
                    findings.append({
                        'service': 'RDS',
                        'resource': cluster_id,
                        'resource_type': 'DBCluster',
                        'region': region,
                        'severity': 'low',
                        'finding_type': 'short_backup_retention',
                        'title': 'RDS cluster has short backup retention',
                        'description': f'Cluster {cluster_id} has backup retention period of only {cluster.get("BackupRetentionPeriod")} days',
                        'recommendation': 'Consider increasing backup retention period to at least 7 days',
                        'details': {
                            'cluster_id': cluster_id,
                            'backup_retention_period': cluster.get('BackupRetentionPeriod')
                        }
                    })

                # Check for deletion protection
                if not cluster.get('DeletionProtection', False):
                    findings.append({
                        'service': 'RDS',
                        'resource': cluster_id,
                        'resource_type': 'DBCluster',
                        'region': region,
                        'severity': 'medium',
                        'finding_type': 'no_deletion_protection',
                        'title': 'RDS cluster has no deletion protection',
                        'description': f'Cluster {cluster_id} does not have deletion protection enabled',
                        'recommendation': 'Enable deletion protection for production clusters',
                        'details': {
                            'cluster_id': cluster_id
                        }
                    })

    except Exception as e:
        print(f"Error auditing RDS clusters in {region}: {str(e)}")

    return findings
