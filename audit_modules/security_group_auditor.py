"""
Security Group Auditor
Checks for overly permissive security group rules
"""
import boto3
from typing import List, Dict, Any

def audit_security_groups(accounts: List[str]) -> List[Dict[str, Any]]:
    """
    Audit security groups for overly permissive rules
    """
    findings = []
    ec2_client = boto3.client('ec2')

    try:
        # Get all regions
        regions = [region['RegionName'] for region in ec2_client.describe_regions()['Regions']]

        for region in regions:
            regional_client = boto3.client('ec2', region_name=region)

            # Audit security groups
            findings.extend(audit_security_groups_in_region(regional_client, region))

    except Exception as e:
        findings.append({
            'service': 'EC2',
            'resource': 'N/A',
            'severity': 'high',
            'finding_type': 'audit_error',
            'title': 'Error during Security Group audit',
            'description': str(e),
            'recommendation': 'Check Lambda IAM permissions for EC2'
        })

    return findings

def audit_security_groups_in_region(ec2_client, region: str) -> List[Dict[str, Any]]:
    """Audit security groups in a specific region"""
    findings = []

    try:
        paginator = ec2_client.get_paginator('describe_security_groups')
        for page in paginator.paginate():
            for sg in page['SecurityGroups']:
                sg_id = sg['GroupId']
                sg_name = sg['GroupName']
                vpc_id = sg.get('VpcId', 'EC2-Classic')

                # Check ingress rules
                for rule in sg.get('IpPermissions', []):
                    findings.extend(analyze_rule(sg_id, sg_name, vpc_id, region, rule, 'ingress'))

                # Check egress rules
                for rule in sg.get('IpPermissionsEgress', []):
                    findings.extend(analyze_rule(sg_id, sg_name, vpc_id, region, rule, 'egress'))

                # Check for default security group with rules
                if sg_name == 'default' and (len(sg.get('IpPermissions', [])) > 0 or len(sg.get('IpPermissionsEgress', [])) > 1):
                    findings.append({
                        'service': 'EC2',
                        'resource': sg_id,
                        'resource_name': sg_name,
                        'resource_type': 'SecurityGroup',
                        'region': region,
                        'severity': 'medium',
                        'finding_type': 'default_sg_in_use',
                        'title': 'Default security group has rules configured',
                        'description': f'Default security group {sg_id} in VPC {vpc_id} has custom rules',
                        'recommendation': 'Avoid using default security groups. Create custom security groups for each use case',
                        'details': {
                            'security_group_id': sg_id,
                            'vpc_id': vpc_id,
                            'ingress_rules': len(sg.get('IpPermissions', [])),
                            'egress_rules': len(sg.get('IpPermissionsEgress', []))
                        }
                    })

                # Check for unused security groups
                if not sg.get('Tags'):
                    # This is a simplified check - in production you'd want to check if it's actually attached to anything
                    pass

    except Exception as e:
        print(f"Error auditing security groups in {region}: {str(e)}")

    return findings

def analyze_rule(sg_id: str, sg_name: str, vpc_id: str, region: str, rule: Dict, direction: str) -> List[Dict[str, Any]]:
    """Analyze a single security group rule"""
    findings = []

    from_port = rule.get('FromPort', 0)
    to_port = rule.get('ToPort', 65535)
    protocol = rule.get('IpProtocol', '-1')

    # Get port range description
    if protocol == '-1':
        port_desc = 'all ports/protocols'
        severity_multiplier = 2  # More severe
    elif from_port == to_port:
        port_desc = f'port {from_port}/{protocol}'
        severity_multiplier = 1
    else:
        port_desc = f'ports {from_port}-{to_port}/{protocol}'
        severity_multiplier = 1.5

    # Check IPv4 ranges
    for ip_range in rule.get('IpRanges', []):
        cidr = ip_range.get('CidrIp', '')
        description = ip_range.get('Description', 'No description')

        if cidr == '0.0.0.0/0':
            # Determine severity based on port and direction
            severity = determine_public_access_severity(from_port, to_port, protocol, direction)

            findings.append({
                'service': 'EC2',
                'resource': sg_id,
                'resource_name': sg_name,
                'resource_type': 'SecurityGroup',
                'region': region,
                'severity': severity,
                'finding_type': f'public_{direction}_rule',
                'title': f'Security group allows {direction} from anywhere',
                'description': f'Security group {sg_name} ({sg_id}) allows {direction} traffic from 0.0.0.0/0 on {port_desc}',
                'recommendation': f'Restrict {direction} rules to specific IP ranges or security groups. Remove 0.0.0.0/0 access',
                'details': {
                    'security_group_id': sg_id,
                    'security_group_name': sg_name,
                    'vpc_id': vpc_id,
                    'direction': direction,
                    'cidr': cidr,
                    'from_port': from_port,
                    'to_port': to_port,
                    'protocol': protocol,
                    'description': description
                }
            })

        # Check for overly broad CIDR ranges
        elif '/' in cidr:
            prefix_length = int(cidr.split('/')[1])
            if prefix_length < 16 and direction == 'ingress':
                findings.append({
                    'service': 'EC2',
                    'resource': sg_id,
                    'resource_name': sg_name,
                    'resource_type': 'SecurityGroup',
                    'region': region,
                    'severity': 'low',
                    'finding_type': 'broad_cidr_range',
                    'title': 'Security group allows ingress from broad CIDR range',
                    'description': f'Security group {sg_name} ({sg_id}) allows ingress from {cidr} (/{prefix_length}) on {port_desc}',
                    'recommendation': 'Use more specific CIDR ranges when possible',
                    'details': {
                        'security_group_id': sg_id,
                        'security_group_name': sg_name,
                        'vpc_id': vpc_id,
                        'cidr': cidr,
                        'from_port': from_port,
                        'to_port': to_port,
                        'protocol': protocol
                    }
                })

    # Check IPv6 ranges
    for ipv6_range in rule.get('Ipv6Ranges', []):
        cidr = ipv6_range.get('CidrIpv6', '')
        description = ipv6_range.get('Description', 'No description')

        if cidr == '::/0':
            severity = determine_public_access_severity(from_port, to_port, protocol, direction)

            findings.append({
                'service': 'EC2',
                'resource': sg_id,
                'resource_name': sg_name,
                'resource_type': 'SecurityGroup',
                'region': region,
                'severity': severity,
                'finding_type': f'public_ipv6_{direction}_rule',
                'title': f'Security group allows {direction} from anywhere (IPv6)',
                'description': f'Security group {sg_name} ({sg_id}) allows {direction} traffic from ::/0 on {port_desc}',
                'recommendation': f'Restrict {direction} rules to specific IP ranges or security groups',
                'details': {
                    'security_group_id': sg_id,
                    'security_group_name': sg_name,
                    'vpc_id': vpc_id,
                    'direction': direction,
                    'cidr': cidr,
                    'from_port': from_port,
                    'to_port': to_port,
                    'protocol': protocol,
                    'description': description
                }
            })

    return findings

def determine_public_access_severity(from_port: int, to_port: int, protocol: str, direction: str) -> str:
    """
    Determine the severity of public access based on ports and protocol
    """
    if direction == 'egress':
        # Egress is generally less critical, but still noteworthy
        if protocol == '-1':
            return 'medium'
        return 'low'

    # For ingress, check specific dangerous ports
    dangerous_ports = [
        22,    # SSH
        3389,  # RDP
        3306,  # MySQL
        5432,  # PostgreSQL
        1433,  # MS SQL
        27017, # MongoDB
        6379,  # Redis
        9200,  # Elasticsearch
        5984,  # CouchDB
        7000,  # Cassandra
        8086,  # InfluxDB
    ]

    management_ports = [22, 3389]

    # Check if any dangerous port is in the range
    if protocol == '-1':  # All protocols
        return 'critical'

    for port in dangerous_ports:
        if from_port <= port <= to_port:
            if port in management_ports:
                return 'critical'
            return 'high'

    # Check for common web ports (lower severity)
    web_ports = [80, 443, 8080, 8443]
    for port in web_ports:
        if from_port <= port <= to_port:
            return 'medium'

    # Default for other ports
    if to_port - from_port > 100:  # Large port range
        return 'high'

    return 'medium'
