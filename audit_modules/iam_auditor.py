"""
IAM Security Auditor
Checks for IAM security issues including inactive users, excessive permissions, etc.
"""
import boto3
from datetime import datetime, timedelta
from typing import List, Dict, Any

def audit_iam(accounts: List[str]) -> List[Dict[str, Any]]:
    """
    Audit IAM users, roles, and policies for security issues
    """
    findings = []
    iam_client = boto3.client('iam')

    try:
        # Audit IAM Users
        findings.extend(audit_iam_users(iam_client))

        # Audit IAM Roles
        findings.extend(audit_iam_roles(iam_client))

        # Audit IAM Policies
        findings.extend(audit_iam_policies(iam_client))

        # Check for root account usage
        findings.extend(check_root_account_usage(iam_client))

        # Check password policy
        findings.extend(check_password_policy(iam_client))

    except Exception as e:
        findings.append({
            'service': 'IAM',
            'resource': 'N/A',
            'severity': 'high',
            'finding_type': 'audit_error',
            'title': 'Error during IAM audit',
            'description': str(e),
            'recommendation': 'Check Lambda IAM permissions'
        })

    return findings

def audit_iam_users(iam_client) -> List[Dict[str, Any]]:
    """Audit IAM users for security issues"""
    findings = []
    paginator = iam_client.get_paginator('list_users')

    for page in paginator.paginate():
        for user in page['Users']:
            username = user['UserName']

            # Get user details including last activity
            try:
                # Check password last used
                password_last_used = user.get('PasswordLastUsed')
                if password_last_used:
                    days_since_password = (datetime.now(password_last_used.tzinfo) - password_last_used).days
                    if days_since_password > 90:
                        findings.append({
                            'service': 'IAM',
                            'resource': username,
                            'resource_type': 'User',
                            'severity': 'medium',
                            'finding_type': 'inactive_user',
                            'title': f'IAM User inactive for {days_since_password} days',
                            'description': f'User {username} has not used password in {days_since_password} days but still has active credentials',
                            'recommendation': 'Consider disabling or removing inactive user accounts',
                            'details': {
                                'user': username,
                                'password_last_used': password_last_used.isoformat(),
                                'days_inactive': days_since_password
                            }
                        })

                # Check access keys
                access_keys = iam_client.list_access_keys(UserName=username)['AccessKeyMetadata']
                for key in access_keys:
                    key_age = (datetime.now(key['CreateDate'].tzinfo) - key['CreateDate']).days

                    # Old access keys
                    if key_age > 90:
                        findings.append({
                            'service': 'IAM',
                            'resource': username,
                            'resource_type': 'AccessKey',
                            'severity': 'high',
                            'finding_type': 'old_access_key',
                            'title': f'Access key older than 90 days',
                            'description': f'User {username} has access key {key["AccessKeyId"]} that is {key_age} days old',
                            'recommendation': 'Rotate access keys regularly (at least every 90 days)',
                            'details': {
                                'user': username,
                                'access_key_id': key['AccessKeyId'],
                                'key_age_days': key_age,
                                'status': key['Status']
                            }
                        })

                    # Check last access for key
                    try:
                        last_used = iam_client.get_access_key_last_used(AccessKeyId=key['AccessKeyId'])
                        if 'LastUsedDate' in last_used.get('AccessKeyLastUsed', {}):
                            last_used_date = last_used['AccessKeyLastUsed']['LastUsedDate']
                            days_since_used = (datetime.now(last_used_date.tzinfo) - last_used_date).days
                            if days_since_used > 90 and key['Status'] == 'Active':
                                findings.append({
                                    'service': 'IAM',
                                    'resource': username,
                                    'resource_type': 'AccessKey',
                                    'severity': 'medium',
                                    'finding_type': 'unused_access_key',
                                    'title': f'Unused access key for {days_since_used} days',
                                    'description': f'User {username} has an active access key not used in {days_since_used} days',
                                    'recommendation': 'Deactivate or delete unused access keys',
                                    'details': {
                                        'user': username,
                                        'access_key_id': key['AccessKeyId'],
                                        'days_since_used': days_since_used
                                    }
                                })
                    except Exception:
                        pass

                # Check for excessive permissions
                user_policies = iam_client.list_attached_user_policies(UserName=username)['AttachedPolicies']
                inline_policies = iam_client.list_user_policies(UserName=username)['PolicyNames']

                # Check for AdministratorAccess
                for policy in user_policies:
                    if policy['PolicyName'] == 'AdministratorAccess':
                        findings.append({
                            'service': 'IAM',
                            'resource': username,
                            'resource_type': 'User',
                            'severity': 'high',
                            'finding_type': 'excessive_permissions',
                            'title': 'User has AdministratorAccess policy',
                            'description': f'User {username} has AdministratorAccess attached directly',
                            'recommendation': 'Avoid attaching AdministratorAccess to users. Use roles with temporary credentials instead',
                            'details': {
                                'user': username,
                                'policy': policy['PolicyName']
                            }
                        })

                # Check if user has both console and programmatic access
                if password_last_used and len(access_keys) > 0:
                    # Get user groups to check for significant permissions
                    groups = iam_client.list_groups_for_user(UserName=username)['Groups']
                    if len(user_policies) > 3 or len(inline_policies) > 0 or len(groups) > 2:
                        findings.append({
                            'service': 'IAM',
                            'resource': username,
                            'resource_type': 'User',
                            'severity': 'info',
                            'finding_type': 'dual_access_method',
                            'title': 'User has both console and programmatic access',
                            'description': f'User {username} has both password and access keys with {len(user_policies) + len(inline_policies)} policies',
                            'recommendation': 'Review if user needs both access methods',
                            'details': {
                                'user': username,
                                'attached_policies': len(user_policies),
                                'inline_policies': len(inline_policies),
                                'groups': len(groups)
                            }
                        })

                # Check for MFA
                mfa_devices = iam_client.list_mfa_devices(UserName=username)['MFADevices']
                if not mfa_devices and (password_last_used or len(user_policies) > 0):
                    findings.append({
                        'service': 'IAM',
                        'resource': username,
                        'resource_type': 'User',
                        'severity': 'high',
                        'finding_type': 'no_mfa',
                        'title': 'User does not have MFA enabled',
                        'description': f'User {username} has console access or significant permissions but no MFA device configured',
                        'recommendation': 'Enable MFA for all users with console access or elevated permissions',
                        'details': {
                            'user': username,
                            'has_console_access': password_last_used is not None,
                            'policy_count': len(user_policies)
                        }
                    })

            except Exception as e:
                print(f"Error auditing user {username}: {str(e)}")
                continue

    return findings

def audit_iam_roles(iam_client) -> List[Dict[str, Any]]:
    """Audit IAM roles for security issues"""
    findings = []
    paginator = iam_client.get_paginator('list_roles')

    for page in paginator.paginate():
        for role in page['Roles']:
            role_name = role['RoleName']

            try:
                # Check for overly permissive trust policies
                assume_role_policy = role['AssumeRolePolicyDocument']

                # Check for wildcards in principal
                if isinstance(assume_role_policy, dict):
                    for statement in assume_role_policy.get('Statement', []):
                        principal = statement.get('Principal', {})

                        if principal == '*' or principal.get('AWS') == '*':
                            findings.append({
                                'service': 'IAM',
                                'resource': role_name,
                                'resource_type': 'Role',
                                'severity': 'critical',
                                'finding_type': 'public_assume_role',
                                'title': 'Role can be assumed by anyone',
                                'description': f'Role {role_name} has a trust policy allowing any AWS account to assume it',
                                'recommendation': 'Restrict the trust policy to specific AWS accounts or services',
                                'details': {
                                    'role': role_name,
                                    'trust_policy': statement
                                }
                            })

                # Check for roles with AdministratorAccess
                attached_policies = iam_client.list_attached_role_policies(RoleName=role_name)['AttachedPolicies']
                for policy in attached_policies:
                    if 'Admin' in policy['PolicyName'] or policy['PolicyName'] == 'AdministratorAccess':
                        # Check if role is frequently used (this is informational)
                        findings.append({
                            'service': 'IAM',
                            'resource': role_name,
                            'resource_type': 'Role',
                            'severity': 'medium',
                            'finding_type': 'admin_role',
                            'title': 'Role has administrative permissions',
                            'description': f'Role {role_name} has {policy["PolicyName"]} attached',
                            'recommendation': 'Review if full administrative access is necessary. Consider using more restrictive permissions',
                            'details': {
                                'role': role_name,
                                'policy': policy['PolicyName']
                            }
                        })

            except Exception as e:
                print(f"Error auditing role {role_name}: {str(e)}")
                continue

    return findings

def audit_iam_policies(iam_client) -> List[Dict[str, Any]]:
    """Audit IAM policies for overly permissive configurations"""
    findings = []

    try:
        # List customer managed policies
        paginator = iam_client.get_paginator('list_policies')
        for page in paginator.paginate(Scope='Local'):
            for policy in page['Policies']:
                policy_name = policy['PolicyName']

                try:
                    # Get policy version
                    policy_version = iam_client.get_policy_version(
                        PolicyArn=policy['Arn'],
                        VersionId=policy['DefaultVersionId']
                    )

                    document = policy_version['PolicyVersion']['Document']

                    # Check for overly permissive actions
                    for statement in document.get('Statement', []):
                        if statement.get('Effect') == 'Allow':
                            actions = statement.get('Action', [])
                            resources = statement.get('Resource', [])

                            if isinstance(actions, str):
                                actions = [actions]
                            if isinstance(resources, str):
                                resources = [resources]

                            # Check for * actions
                            if '*' in actions or '*:*' in actions:
                                findings.append({
                                    'service': 'IAM',
                                    'resource': policy_name,
                                    'resource_type': 'Policy',
                                    'severity': 'high',
                                    'finding_type': 'wildcard_actions',
                                    'title': 'Policy allows all actions',
                                    'description': f'Policy {policy_name} contains statements allowing all actions (*)',
                                    'recommendation': 'Restrict policy to specific required actions',
                                    'details': {
                                        'policy': policy_name,
                                        'policy_arn': policy['Arn'],
                                        'resources': resources
                                    }
                                })

                            # Check for * resources with powerful actions
                            if '*' in resources:
                                dangerous_actions = [a for a in actions if any(
                                    dangerous in a.lower() for dangerous in
                                    ['delete', 'create', 'put', 'modify', 'update', '*']
                                )]
                                if dangerous_actions:
                                    findings.append({
                                        'service': 'IAM',
                                        'resource': policy_name,
                                        'resource_type': 'Policy',
                                        'severity': 'medium',
                                        'finding_type': 'wildcard_resources',
                                        'title': 'Policy allows actions on all resources',
                                        'description': f'Policy {policy_name} allows {len(dangerous_actions)} potentially dangerous actions on all resources',
                                        'recommendation': 'Restrict policy to specific resources',
                                        'details': {
                                            'policy': policy_name,
                                            'policy_arn': policy['Arn'],
                                            'actions': dangerous_actions[:10]
                                        }
                                    })

                except Exception as e:
                    print(f"Error auditing policy {policy_name}: {str(e)}")
                    continue

    except Exception as e:
        print(f"Error listing policies: {str(e)}")

    return findings

def check_root_account_usage(iam_client) -> List[Dict[str, Any]]:
    """Check for root account usage"""
    findings = []

    try:
        # Get credential report
        try:
            iam_client.generate_credential_report()
            import time
            time.sleep(2)  # Wait for report generation
        except:
            pass

        report = iam_client.get_credential_report()
        import csv
        from io import StringIO

        csv_data = StringIO(report['Content'].decode('utf-8'))
        reader = csv.DictReader(csv_data)

        for row in reader:
            if row['user'] == '<root_account>':
                # Check if root has access keys
                if row.get('access_key_1_active') == 'true' or row.get('access_key_2_active') == 'true':
                    findings.append({
                        'service': 'IAM',
                        'resource': 'root',
                        'resource_type': 'User',
                        'severity': 'critical',
                        'finding_type': 'root_access_key',
                        'title': 'Root account has active access keys',
                        'description': 'The root account has active access keys, which is a critical security risk',
                        'recommendation': 'Delete root account access keys immediately. Use IAM users or roles instead',
                        'details': {
                            'access_key_1_active': row.get('access_key_1_active'),
                            'access_key_2_active': row.get('access_key_2_active')
                        }
                    })

                # Check root account MFA
                if row.get('mfa_active') != 'true':
                    findings.append({
                        'service': 'IAM',
                        'resource': 'root',
                        'resource_type': 'User',
                        'severity': 'critical',
                        'finding_type': 'root_no_mfa',
                        'title': 'Root account does not have MFA enabled',
                        'description': 'The root account does not have MFA enabled',
                        'recommendation': 'Enable MFA for the root account immediately',
                        'details': {}
                    })

    except Exception as e:
        print(f"Error checking root account: {str(e)}")

    return findings

def check_password_policy(iam_client) -> List[Dict[str, Any]]:
    """Check IAM password policy"""
    findings = []

    try:
        policy = iam_client.get_account_password_policy()['PasswordPolicy']

        # Check password requirements
        if policy.get('MinimumPasswordLength', 0) < 14:
            findings.append({
                'service': 'IAM',
                'resource': 'PasswordPolicy',
                'resource_type': 'AccountSetting',
                'severity': 'medium',
                'finding_type': 'weak_password_policy',
                'title': 'Password policy requires short passwords',
                'description': f'Password policy allows passwords shorter than 14 characters (current: {policy.get("MinimumPasswordLength", 0)})',
                'recommendation': 'Set minimum password length to at least 14 characters',
                'details': policy
            })

        if not policy.get('RequireSymbols') or not policy.get('RequireNumbers'):
            findings.append({
                'service': 'IAM',
                'resource': 'PasswordPolicy',
                'resource_type': 'AccountSetting',
                'severity': 'medium',
                'finding_type': 'weak_password_policy',
                'title': 'Password policy lacks complexity requirements',
                'description': 'Password policy does not require symbols or numbers',
                'recommendation': 'Require symbols, numbers, uppercase and lowercase characters',
                'details': policy
            })

        if policy.get('MaxPasswordAge', 0) == 0 or policy.get('MaxPasswordAge', 0) > 90:
            findings.append({
                'service': 'IAM',
                'resource': 'PasswordPolicy',
                'resource_type': 'AccountSetting',
                'severity': 'low',
                'finding_type': 'password_rotation',
                'title': 'Password policy does not enforce regular rotation',
                'description': 'Password policy does not require password changes within 90 days',
                'recommendation': 'Set password expiration to 90 days or less',
                'details': policy
            })

    except iam_client.exceptions.NoSuchEntityException:
        findings.append({
            'service': 'IAM',
            'resource': 'PasswordPolicy',
            'resource_type': 'AccountSetting',
            'severity': 'high',
            'finding_type': 'no_password_policy',
            'title': 'No password policy configured',
            'description': 'Account does not have a password policy configured',
            'recommendation': 'Configure a strong password policy for IAM users',
            'details': {}
        })
    except Exception as e:
        print(f"Error checking password policy: {str(e)}")

    return findings
