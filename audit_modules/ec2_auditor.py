"""
EC2 Security Auditor
Checks for EC2 security issues including public instances, unencrypted volumes, etc.
"""
import boto3
from typing import List, Dict, Any
from datetime import datetime, timedelta

def audit_ec2(accounts: List[str]) -> List[Dict[str, Any]]:
    """
    Audit EC2 instances for security issues
    """
    findings = []
    ec2_client = boto3.client('ec2')

    try:
        # Get all regions
        regions = [region['RegionName'] for region in ec2_client.describe_regions()['Regions']]

        for region in regions:
            regional_client = boto3.client('ec2', region_name=region)

            # Audit instances
            findings.extend(audit_instances(regional_client, region))

            # Audit volumes
            findings.extend(audit_volumes(regional_client, region))

            # Audit snapshots
            findings.extend(audit_snapshots(regional_client, region))

            # Audit AMIs
            findings.extend(audit_amis(regional_client, region))

    except Exception as e:
        findings.append({
            'service': 'EC2',
            'resource': 'N/A',
            'severity': 'high',
            'finding_type': 'audit_error',
            'title': 'Error during EC2 audit',
            'description': str(e),
            'recommendation': 'Check Lambda IAM permissions for EC2'
        })

    return findings

def audit_instances(ec2_client, region: str) -> List[Dict[str, Any]]:
    """Audit EC2 instances"""
    findings = []

    try:
        paginator = ec2_client.get_paginator('describe_instances')
        for page in paginator.paginate():
            for reservation in page['Reservations']:
                for instance in reservation['Instances']:
                    instance_id = instance['InstanceId']
                    instance_name = get_tag_value(instance.get('Tags', []), 'Name') or instance_id

                    # Skip terminated instances
                    if instance['State']['Name'] == 'terminated':
                        continue

                    # Check for public IP
                    if instance.get('PublicIpAddress'):
                        findings.append({
                            'service': 'EC2',
                            'resource': instance_id,
                            'resource_name': instance_name,
                            'resource_type': 'Instance',
                            'region': region,
                            'severity': 'medium',
                            'finding_type': 'public_instance',
                            'title': 'EC2 instance has public IP address',
                            'description': f'Instance {instance_name} ({instance_id}) has a public IP address: {instance.get("PublicIpAddress")}',
                            'recommendation': 'Review if public access is necessary. Consider using VPN or AWS Systems Manager Session Manager instead',
                            'details': {
                                'instance_id': instance_id,
                                'public_ip': instance.get('PublicIpAddress'),
                                'vpc_id': instance.get('VpcId'),
                                'subnet_id': instance.get('SubnetId')
                            }
                        })

                    # Check for instances in default VPC
                    if instance.get('VpcId'):
                        vpc = ec2_client.describe_vpcs(VpcIds=[instance['VpcId']])['Vpcs'][0]
                        if vpc.get('IsDefault'):
                            findings.append({
                                'service': 'EC2',
                                'resource': instance_id,
                                'resource_name': instance_name,
                                'resource_type': 'Instance',
                                'region': region,
                                'severity': 'low',
                                'finding_type': 'default_vpc',
                                'title': 'EC2 instance in default VPC',
                                'description': f'Instance {instance_name} ({instance_id}) is running in the default VPC',
                                'recommendation': 'Use custom VPCs with proper network segmentation',
                                'details': {
                                    'instance_id': instance_id,
                                    'vpc_id': instance.get('VpcId')
                                }
                            })

                    # Check for IMDSv1 (Instance Metadata Service v1)
                    metadata_options = instance.get('MetadataOptions', {})
                    if metadata_options.get('HttpTokens') != 'required':
                        findings.append({
                            'service': 'EC2',
                            'resource': instance_id,
                            'resource_name': instance_name,
                            'resource_type': 'Instance',
                            'region': region,
                            'severity': 'medium',
                            'finding_type': 'imdsv1_enabled',
                            'title': 'Instance allows IMDSv1',
                            'description': f'Instance {instance_name} ({instance_id}) allows IMDSv1, which is vulnerable to SSRF attacks',
                            'recommendation': 'Enforce IMDSv2 by setting HttpTokens to "required"',
                            'details': {
                                'instance_id': instance_id,
                                'http_tokens': metadata_options.get('HttpTokens', 'optional')
                            }
                        })

                    # Check for detailed monitoring
                    if not instance.get('Monitoring', {}).get('State') == 'enabled':
                        findings.append({
                            'service': 'EC2',
                            'resource': instance_id,
                            'resource_name': instance_name,
                            'resource_type': 'Instance',
                            'region': region,
                            'severity': 'info',
                            'finding_type': 'monitoring_disabled',
                            'title': 'Detailed monitoring disabled',
                            'description': f'Instance {instance_name} ({instance_id}) does not have detailed monitoring enabled',
                            'recommendation': 'Enable detailed monitoring for better visibility',
                            'details': {
                                'instance_id': instance_id
                            }
                        })

                    # Check for old instances (running > 90 days without updates)
                    launch_time = instance.get('LaunchTime')
                    if launch_time:
                        days_running = (datetime.now(launch_time.tzinfo) - launch_time).days
                        if days_running > 90:
                            findings.append({
                                'service': 'EC2',
                                'resource': instance_id,
                                'resource_name': instance_name,
                                'resource_type': 'Instance',
                                'region': region,
                                'severity': 'low',
                                'finding_type': 'old_instance',
                                'title': f'Instance running for {days_running} days',
                                'description': f'Instance {instance_name} ({instance_id}) has been running for {days_running} days',
                                'recommendation': 'Review if instance is still needed and ensure it has latest security patches',
                                'details': {
                                    'instance_id': instance_id,
                                    'launch_time': launch_time.isoformat(),
                                    'days_running': days_running
                                }
                            })

    except Exception as e:
        print(f"Error auditing EC2 instances in {region}: {str(e)}")

    return findings

def audit_volumes(ec2_client, region: str) -> List[Dict[str, Any]]:
    """Audit EBS volumes"""
    findings = []

    try:
        paginator = ec2_client.get_paginator('describe_volumes')
        for page in paginator.paginate():
            for volume in page['Volumes']:
                volume_id = volume['VolumeId']

                # Check for unencrypted volumes
                if not volume.get('Encrypted', False):
                    findings.append({
                        'service': 'EC2',
                        'resource': volume_id,
                        'resource_type': 'Volume',
                        'region': region,
                        'severity': 'high',
                        'finding_type': 'unencrypted_volume',
                        'title': 'Unencrypted EBS volume',
                        'description': f'Volume {volume_id} is not encrypted',
                        'recommendation': 'Enable encryption for all EBS volumes to protect data at rest',
                        'details': {
                            'volume_id': volume_id,
                            'size': volume.get('Size'),
                            'state': volume.get('State'),
                            'availability_zone': volume.get('AvailabilityZone')
                        }
                    })

                # Check for unattached volumes
                if volume.get('State') == 'available':
                    findings.append({
                        'service': 'EC2',
                        'resource': volume_id,
                        'resource_type': 'Volume',
                        'region': region,
                        'severity': 'low',
                        'finding_type': 'unattached_volume',
                        'title': 'Unattached EBS volume',
                        'description': f'Volume {volume_id} is not attached to any instance',
                        'recommendation': 'Review and delete unused volumes to reduce costs',
                        'details': {
                            'volume_id': volume_id,
                            'size': volume.get('Size'),
                            'encrypted': volume.get('Encrypted', False)
                        }
                    })

    except Exception as e:
        print(f"Error auditing EBS volumes in {region}: {str(e)}")

    return findings

def audit_snapshots(ec2_client, region: str) -> List[Dict[str, Any]]:
    """Audit EBS snapshots"""
    findings = []

    try:
        # Get account ID
        sts_client = boto3.client('sts')
        account_id = sts_client.get_caller_identity()['Account']

        paginator = ec2_client.get_paginator('describe_snapshots')
        for page in paginator.paginate(OwnerIds=[account_id]):
            for snapshot in page['Snapshots']:
                snapshot_id = snapshot['SnapshotId']

                # Check for public snapshots
                try:
                    attrs = ec2_client.describe_snapshot_attribute(
                        Attribute='createVolumePermission',
                        SnapshotId=snapshot_id
                    )

                    for perm in attrs.get('CreateVolumePermissions', []):
                        if perm.get('Group') == 'all':
                            findings.append({
                                'service': 'EC2',
                                'resource': snapshot_id,
                                'resource_type': 'Snapshot',
                                'region': region,
                                'severity': 'critical',
                                'finding_type': 'public_snapshot',
                                'title': 'EBS snapshot is public',
                                'description': f'Snapshot {snapshot_id} is publicly accessible',
                                'recommendation': 'Remove public access immediately and review what data may have been exposed',
                                'details': {
                                    'snapshot_id': snapshot_id,
                                    'volume_id': snapshot.get('VolumeId'),
                                    'encrypted': snapshot.get('Encrypted', False)
                                }
                            })
                except Exception:
                    pass

                # Check for unencrypted snapshots
                if not snapshot.get('Encrypted', False):
                    findings.append({
                        'service': 'EC2',
                        'resource': snapshot_id,
                        'resource_type': 'Snapshot',
                        'region': region,
                        'severity': 'medium',
                        'finding_type': 'unencrypted_snapshot',
                        'title': 'Unencrypted EBS snapshot',
                        'description': f'Snapshot {snapshot_id} is not encrypted',
                        'recommendation': 'Use encrypted volumes to ensure snapshots are encrypted',
                        'details': {
                            'snapshot_id': snapshot_id,
                            'volume_id': snapshot.get('VolumeId'),
                            'size': snapshot.get('VolumeSize')
                        }
                    })

    except Exception as e:
        print(f"Error auditing snapshots in {region}: {str(e)}")

    return findings

def audit_amis(ec2_client, region: str) -> List[Dict[str, Any]]:
    """Audit AMIs"""
    findings = []

    try:
        # Get account ID
        sts_client = boto3.client('sts')
        account_id = sts_client.get_caller_identity()['Account']

        amis = ec2_client.describe_images(Owners=[account_id])['Images']

        for ami in amis:
            ami_id = ami['ImageId']
            ami_name = ami.get('Name', ami_id)

            # Check for public AMIs
            if ami.get('Public', False):
                findings.append({
                    'service': 'EC2',
                    'resource': ami_id,
                    'resource_name': ami_name,
                    'resource_type': 'AMI',
                    'region': region,
                    'severity': 'critical',
                    'finding_type': 'public_ami',
                    'title': 'AMI is public',
                    'description': f'AMI {ami_name} ({ami_id}) is publicly accessible',
                    'recommendation': 'Make AMI private immediately unless it is intentionally meant to be shared publicly',
                    'details': {
                        'ami_id': ami_id,
                        'ami_name': ami_name
                    }
                })

    except Exception as e:
        print(f"Error auditing AMIs in {region}: {str(e)}")

    return findings

def get_tag_value(tags: List[Dict], key: str) -> str:
    """Helper to get tag value"""
    for tag in tags:
        if tag.get('Key') == key:
            return tag.get('Value', '')
    return ''
