# AWS Security Audit Tool

A comprehensive Lambda-based security auditing tool for AWS infrastructure with a web-based dashboard for reviewing findings.

## Features

### Security Audits

The tool performs in-depth security audits across multiple AWS services:

- **IAM Auditing**
  - Inactive users with significant permissions
  - Old or unused access keys (90+ days)
  - Users without MFA
  - Overly permissive policies
  - Root account security issues
  - Password policy compliance

- **EC2 Auditing**
  - Public instances
  - Instances in default VPC
  - IMDSv1 usage (SSRF vulnerability)
  - Unencrypted EBS volumes
  - Public or unencrypted snapshots
  - Public AMIs
  - Long-running instances without updates

- **RDS Auditing**
  - Publicly accessible databases
  - Unencrypted databases
  - Missing or short backup retention
  - Disabled auto minor version upgrades
  - Single-AZ deployments
  - Missing deletion protection
  - Old database engine versions

- **S3 Auditing**
  - Public buckets (ACL or policy)
  - Missing public access block configuration
  - Unencrypted buckets
  - Disabled versioning
  - Missing access logging
  - No lifecycle policies

- **Security Groups**
  - Public access (0.0.0.0/0 or ::/0)
  - Overly permissive rules on sensitive ports
  - Broad CIDR ranges
  - Default security groups in use

### Web Dashboard

Modern, responsive dashboard with:
- Real-time audit execution
- Comprehensive finding visualization
- Multiple severity levels (Critical, High, Medium, Low, Info)
- Advanced filtering (severity, service, finding type, search)
- Export capabilities (JSON, CSV, HTML)
- Expandable finding details

## Architecture

```
┌─────────────────┐
│  Web Dashboard  │
│  (HTML/CSS/JS)  │
└────────┬────────┘
         │ HTTPS
         ▼
┌─────────────────┐
│ Lambda Function │
│   (Python 3.x)  │
└────────┬────────┘
         │ boto3
         ▼
┌─────────────────┐
│   AWS Services  │
│ IAM/EC2/RDS/S3  │
└─────────────────┘
```

## Prerequisites

- AWS Account
- AWS CLI configured
- Python 3.9 or higher
- IAM permissions to create Lambda functions and IAM roles

## Installation

### 1. Clone or Download the Repository

```bash
git clone <repository-url>
cd aws_security_audit_tool
```

### 2. Create Lambda Deployment Package

```bash
# Create a deployment directory
mkdir lambda-package
cd lambda-package

# Copy Lambda function and modules
cp ../lambda_function.py .
cp -r ../audit_modules .

# Install dependencies
pip install -r ../requirements.txt -t .

# Create deployment package
zip -r ../lambda-deployment.zip .
cd ..
```

### 3. Create IAM Role for Lambda

Create an IAM role with the following permissions:

**Trust Policy:**
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Service": "lambda.amazonaws.com"
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
```

**Permissions Policy:**
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "ec2:Describe*",
        "rds:Describe*",
        "s3:GetBucket*",
        "s3:GetObject*",
        "s3:List*",
        "s3:GetEncryptionConfiguration",
        "iam:GetAccountPasswordPolicy",
        "iam:GetAccessKeyLastUsed",
        "iam:GetCredentialReport",
        "iam:GenerateCredentialReport",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "iam:List*",
        "logs:CreateLogGroup",
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    }
  ]
}
```

**Optional - For saving results to S3:**
```json
{
  "Effect": "Allow",
  "Action": [
    "s3:PutObject",
    "s3:PutObjectAcl"
  ],
  "Resource": "arn:aws:s3:::your-results-bucket/*"
}
```

### 4. Deploy Lambda Function

Using AWS CLI:

```bash
# Create the Lambda function
aws lambda create-function \
  --function-name aws-security-audit \
  --runtime python3.9 \
  --role arn:aws:iam::YOUR_ACCOUNT_ID:role/YOUR_LAMBDA_ROLE \
  --handler lambda_function.lambda_handler \
  --zip-file fileb://lambda-deployment.zip \
  --timeout 900 \
  --memory-size 512 \
  --environment Variables={RESULTS_BUCKET=your-results-bucket}
```

Or use the AWS Console:
1. Go to Lambda → Create function
2. Choose "Author from scratch"
3. Set function name: `aws-security-audit`
4. Runtime: Python 3.9 or higher
5. Upload `lambda-deployment.zip`
6. Set handler: `lambda_function.lambda_handler`
7. Set timeout to 15 minutes (900 seconds)
8. Set memory to at least 512 MB
9. Attach the IAM role created in step 3

### 5. Create Lambda Function URL

```bash
aws lambda create-function-url-config \
  --function-name aws-security-audit \
  --auth-type NONE \
  --cors AllowOrigins="*",AllowMethods="POST",AllowHeaders="content-type"
```

Or via Console:
1. Go to your Lambda function
2. Configuration → Function URL → Create function URL
3. Auth type: NONE (or AWS_IAM for secured access)
4. Configure CORS as needed

**Note:** For production use, consider using AWS_IAM authentication or API Gateway with authentication.

### 6. Deploy Web Dashboard

The dashboard is a static website that can be hosted on:

#### Option A: S3 Static Website

```bash
# Create S3 bucket
aws s3 mb s3://your-audit-dashboard

# Upload dashboard files
aws s3 sync dashboard/ s3://your-audit-dashboard/

# Configure for static website hosting
aws s3 website s3://your-audit-dashboard/ \
  --index-document index.html

# Make bucket publicly readable (adjust policy as needed)
aws s3api put-bucket-policy \
  --bucket your-audit-dashboard \
  --policy '{
    "Version": "2012-10-17",
    "Statement": [{
      "Sid": "PublicReadGetObject",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::your-audit-dashboard/*"
    }]
  }'
```

#### Option B: Local Hosting

Simply open `dashboard/index.html` in a web browser.

#### Option C: CloudFront + S3

For production use, set up CloudFront distribution pointing to your S3 bucket for HTTPS support.

## Usage

### Using the Web Dashboard

1. **Open the dashboard** in your web browser
2. **Click "Run New Audit"**
3. **Enter your Lambda Function URL** (from step 5)
4. **Click "Start Audit"** and wait for results
5. **Review findings** using filters and search
6. **Export reports** in JSON, CSV, or HTML format

### Using Lambda Directly

Invoke via AWS CLI:

```bash
aws lambda invoke \
  --function-name aws-security-audit \
  --payload '{}' \
  response.json

cat response.json
```

For specific accounts:

```bash
aws lambda invoke \
  --function-name aws-security-audit \
  --payload '{"accounts": ["123456789012", "987654321098"]}' \
  response.json
```

### Automated Scheduled Audits

Use EventBridge (CloudWatch Events) to run audits on a schedule:

```bash
# Create rule for daily audits
aws events put-rule \
  --name daily-security-audit \
  --schedule-expression "rate(1 day)"

# Add Lambda as target
aws events put-targets \
  --rule daily-security-audit \
  --targets "Id"="1","Arn"="arn:aws:lambda:REGION:ACCOUNT:function:aws-security-audit"

# Grant EventBridge permission to invoke Lambda
aws lambda add-permission \
  --function-name aws-security-audit \
  --statement-id daily-security-audit \
  --action lambda:InvokeFunction \
  --principal events.amazonaws.com \
  --source-arn arn:aws:events:REGION:ACCOUNT:rule/daily-security-audit
```

## Finding Severity Levels

- **Critical**: Immediate action required (e.g., public databases, root account access keys)
- **High**: Serious security issues (e.g., unencrypted data, no MFA, old access keys)
- **Medium**: Important security improvements (e.g., public instances, missing backups)
- **Low**: Best practice recommendations (e.g., monitoring settings, lifecycle policies)
- **Info**: Informational findings for awareness

## Security Considerations

1. **Lambda Function URL**: For production, use AWS_IAM authentication or API Gateway
2. **IAM Permissions**: Follow principle of least privilege
3. **Results Storage**: If storing results in S3, ensure bucket is private and encrypted
4. **Dashboard Access**: Host dashboard behind authentication for production use
5. **Cross-Account Auditing**: Use AWS Organizations and cross-account roles

## Customization

### Adding New Audit Checks

1. Modify the appropriate auditor file in `audit_modules/`
2. Add new check function
3. Return findings in the standard format:

```python
{
    'service': 'ServiceName',
    'resource': 'resource-id',
    'resource_type': 'ResourceType',
    'region': 'us-east-1',
    'severity': 'high',  # critical, high, medium, low, info
    'finding_type': 'unique_finding_type',
    'title': 'Short title',
    'description': 'Detailed description',
    'recommendation': 'How to fix',
    'details': {
        'key': 'value'
    }
}
```

### Customizing Dashboard

Edit the files in the `dashboard/` directory:
- `index.html`: Structure
- `styles.css`: Styling
- `script.js`: Functionality

## Troubleshooting

### Lambda Timeout

If audits timeout, increase Lambda timeout to maximum (15 minutes) and memory to 1024 MB.

### Permission Errors

Ensure the Lambda IAM role has all required read permissions for AWS services.

### CORS Errors

Configure Lambda Function URL CORS settings to allow your dashboard origin.

### No Findings Displayed

Check browser console for errors. Verify Lambda Function URL is correct and accessible.

## Cost Estimation

Approximate monthly costs for typical usage:

- Lambda: ~$2-5 (daily audits, 256-512 MB, 5-10 min execution)
- S3: < $1 (dashboard hosting + results storage)
- Data Transfer: < $1
- **Total: ~$3-7/month**

## Contributing

Feel free to submit issues, fork the repository, and create pull requests for any improvements.

## License

MIT License - feel free to use this tool for your AWS security audits.

## Disclaimer

This tool is provided as-is for security auditing purposes. Always test in a non-production environment first. The tool performs read-only operations but ensure you understand the IAM permissions granted.
