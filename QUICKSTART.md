# Quick Start Guide

Get your AWS Security Audit Tool up and running in minutes!

## Prerequisites

- AWS Account with appropriate permissions
- AWS CLI configured (`aws configure`)
- Python 3.9+ installed
- `pip` and `zip` utilities available

## Quick Deployment (Automated)

### 1. Run the Deployment Script

```bash
chmod +x deploy.sh
./deploy.sh
```

The script will:
- Create an IAM role with necessary permissions (or use an existing one)
- Package the Lambda function
- Deploy to AWS Lambda
- Create a Lambda Function URL
- Display the Function URL for the dashboard

### 2. Open the Dashboard

```bash
# Option 1: Open directly in browser
open dashboard/index.html

# Option 2: Use Python's built-in server
cd dashboard
python3 -m http.server 8000
# Then open http://localhost:8000 in your browser
```

### 3. Run Your First Audit

1. Click **"Run New Audit"**
2. Paste the Lambda Function URL from the deployment
3. Click **"Start Audit"**
4. Wait for results (typically 2-5 minutes for a standard account)
5. Review findings and export reports as needed

## Manual Deployment (Step by Step)

### 1. Create Deployment Package

```bash
# Create package directory
mkdir lambda-package
cd lambda-package

# Copy files
cp ../lambda_function.py .
cp -r ../audit_modules .

# Install dependencies
pip install -r ../requirements.txt -t .

# Create zip
zip -r ../lambda-deployment.zip .
cd ..
```

### 2. Create IAM Role

```bash
# Use the provided policy
aws iam create-role \
  --role-name aws-security-audit-role \
  --assume-role-policy-document file://iam-trust-policy.json

aws iam put-role-policy \
  --role-name aws-security-audit-role \
  --policy-name SecurityAuditPolicy \
  --policy-document file://iam-policy.json
```

Create `iam-trust-policy.json`:
```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Service": "lambda.amazonaws.com"},
    "Action": "sts:AssumeRole"
  }]
}
```

### 3. Deploy Lambda

```bash
aws lambda create-function \
  --function-name aws-security-audit \
  --runtime python3.9 \
  --role arn:aws:iam::YOUR_ACCOUNT_ID:role/aws-security-audit-role \
  --handler lambda_function.lambda_handler \
  --zip-file fileb://lambda-deployment.zip \
  --timeout 900 \
  --memory-size 512
```

### 4. Create Function URL

```bash
aws lambda create-function-url-config \
  --function-name aws-security-audit \
  --auth-type NONE \
  --cors AllowOrigins="*",AllowMethods="POST",AllowHeaders="content-type"

aws lambda add-permission \
  --function-name aws-security-audit \
  --statement-id FunctionURLAllowPublicAccess \
  --action lambda:InvokeFunctionUrl \
  --principal "*" \
  --function-url-auth-type NONE
```

## Testing

### Test Lambda Directly

```bash
aws lambda invoke \
  --function-name aws-security-audit \
  --payload '{}' \
  response.json

cat response.json | jq .
```

### Test via Dashboard

1. Open `dashboard/index.html`
2. Configure Lambda URL
3. Run audit
4. View results

## Common Issues

### Lambda Timeout
**Error:** Task timed out after X seconds

**Solution:** Increase timeout and memory:
```bash
aws lambda update-function-configuration \
  --function-name aws-security-audit \
  --timeout 900 \
  --memory-size 1024
```

### Permission Denied
**Error:** AccessDeniedException or similar

**Solution:** Check IAM role has all required permissions from `iam-policy.json`

### CORS Error in Dashboard
**Error:** CORS policy blocked the request

**Solution:** Update Lambda Function URL CORS configuration:
```bash
aws lambda update-function-url-config \
  --function-name aws-security-audit \
  --cors AllowOrigins="*",AllowMethods="POST,GET",AllowHeaders="*"
```

### No Results in Dashboard
**Error:** Dashboard shows empty or error

**Solution:**
1. Check browser console for errors
2. Verify Lambda Function URL is correct
3. Test Lambda directly with AWS CLI
4. Check Lambda CloudWatch logs for errors

## Scheduled Audits

Set up daily automatic audits:

```bash
# Create EventBridge rule
aws events put-rule \
  --name daily-security-audit \
  --schedule-expression "cron(0 8 * * ? *)"  # 8 AM UTC daily

# Add Lambda as target
aws events put-targets \
  --rule daily-security-audit \
  --targets "Id"="1","Arn"="arn:aws:lambda:REGION:ACCOUNT:function:aws-security-audit"

# Grant permission
aws lambda add-permission \
  --function-name aws-security-audit \
  --statement-id EventBridgeInvoke \
  --action lambda:InvokeFunction \
  --principal events.amazonaws.com
```

## Security Best Practices

For production use:

1. **Enable AWS_IAM authentication** on Function URL
2. **Use API Gateway** with authentication instead of direct Function URL
3. **Store results in S3** with encryption and bucket policies
4. **Use CloudFront** to serve the dashboard over HTTPS
5. **Implement alerting** for critical findings via SNS
6. **Restrict IAM permissions** to minimum required
7. **Enable CloudTrail** to log all audit activities

## Next Steps

- Review the full [README.md](README.md) for detailed documentation
- Customize audit checks in `audit_modules/`
- Set up automated alerting for critical findings
- Integrate with your CI/CD pipeline
- Configure cross-account auditing using AWS Organizations

## Support

For issues or questions:
- Check the main [README.md](README.md)
- Review CloudWatch Logs for Lambda errors
- Verify IAM permissions are correctly configured

## Example Use Cases

### Daily Security Posture Check
Schedule the audit to run daily and email reports to your security team.

### Pre-Production Validation
Run audit in staging before deploying to production.

### Compliance Reporting
Export findings to CSV/HTML for compliance audits.

### Continuous Monitoring
Integrate with your monitoring stack to track security trends over time.

Happy auditing! 🔒
