#!/bin/bash
# AWS Security Audit Tool - Deployment Script

set -e

echo "AWS Security Audit Tool - Deployment Script"
echo "============================================"
echo ""

# Configuration
FUNCTION_NAME="aws-security-audit"
RUNTIME="python3.9"
HANDLER="lambda_function.lambda_handler"
TIMEOUT=900
MEMORY=512

# Check if AWS CLI is installed
if ! command -v aws &> /dev/null; then
    echo "Error: AWS CLI is not installed. Please install it first."
    exit 1
fi

# Check if user is logged in
if ! aws sts get-caller-identity &> /dev/null; then
    echo "Error: AWS credentials not configured. Please run 'aws configure' first."
    exit 1
fi

ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
REGION=$(aws configure get region)

echo "Deploying to AWS Account: $ACCOUNT_ID"
echo "Region: $REGION"
echo ""

# Get IAM role ARN
read -p "Enter the IAM Role ARN for Lambda (or press Enter to create one): " ROLE_ARN

if [ -z "$ROLE_ARN" ]; then
    echo ""
    echo "Creating IAM role for Lambda..."

    ROLE_NAME="aws-security-audit-lambda-role"

    # Create trust policy
    cat > /tmp/trust-policy.json <<EOF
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
EOF

    # Create role
    aws iam create-role \
        --role-name $ROLE_NAME \
        --assume-role-policy-document file:///tmp/trust-policy.json \
        --description "Role for AWS Security Audit Lambda Function" \
        2>/dev/null || echo "Role may already exist, continuing..."

    # Attach AWS managed policy for Lambda basic execution
    aws iam attach-role-policy \
        --role-name $ROLE_NAME \
        --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole

    # Create and attach custom policy
    cat > /tmp/audit-policy.json <<EOF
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
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    }
  ]
}
EOF

    POLICY_NAME="aws-security-audit-policy"
    POLICY_ARN="arn:aws:iam::${ACCOUNT_ID}:policy/${POLICY_NAME}"

    # Create policy if it doesn't exist
    aws iam create-policy \
        --policy-name $POLICY_NAME \
        --policy-document file:///tmp/audit-policy.json \
        --description "Policy for AWS Security Audit Lambda" \
        2>/dev/null || echo "Policy may already exist, continuing..."

    # Attach custom policy
    aws iam attach-role-policy \
        --role-name $ROLE_NAME \
        --policy-arn $POLICY_ARN

    ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/${ROLE_NAME}"

    echo "Created IAM role: $ROLE_ARN"
    echo "Waiting 10 seconds for IAM role to propagate..."
    sleep 10
fi

echo ""
echo "Creating Lambda deployment package..."

# Clean up any existing package
rm -rf lambda-package
rm -f lambda-deployment.zip

# Create package directory
mkdir -p lambda-package

# Copy Lambda function and modules
cp lambda_function.py lambda-package/
cp -r audit_modules lambda-package/

# Install dependencies
echo "Installing dependencies..."
pip install -r requirements.txt -t lambda-package/ -q

# Create zip file
cd lambda-package
zip -r ../lambda-deployment.zip . > /dev/null
cd ..

echo "Deployment package created: lambda-deployment.zip"
echo ""

# Check if function exists
FUNCTION_EXISTS=$(aws lambda get-function --function-name $FUNCTION_NAME 2>/dev/null || echo "")

if [ -z "$FUNCTION_EXISTS" ]; then
    echo "Creating Lambda function..."

    aws lambda create-function \
        --function-name $FUNCTION_NAME \
        --runtime $RUNTIME \
        --role $ROLE_ARN \
        --handler $HANDLER \
        --zip-file fileb://lambda-deployment.zip \
        --timeout $TIMEOUT \
        --memory-size $MEMORY \
        --description "AWS Security Audit Tool"

    echo "Lambda function created successfully!"
else
    echo "Updating existing Lambda function..."

    aws lambda update-function-code \
        --function-name $FUNCTION_NAME \
        --zip-file fileb://lambda-deployment.zip

    echo "Lambda function updated successfully!"
fi

echo ""

# Create or get Function URL
echo "Setting up Lambda Function URL..."

FUNCTION_URL=$(aws lambda get-function-url-config --function-name $FUNCTION_NAME 2>/dev/null | jq -r '.FunctionUrl' || echo "")

if [ -z "$FUNCTION_URL" ] || [ "$FUNCTION_URL" == "null" ]; then
    aws lambda create-function-url-config \
        --function-name $FUNCTION_NAME \
        --auth-type NONE \
        --cors AllowOrigins="*",AllowMethods="POST,GET",AllowHeaders="content-type"

    # Add permission for public access
    aws lambda add-permission \
        --function-name $FUNCTION_NAME \
        --statement-id FunctionURLAllowPublicAccess \
        --action lambda:InvokeFunctionUrl \
        --principal "*" \
        --function-url-auth-type NONE \
        2>/dev/null || echo "Permission may already exist"

    FUNCTION_URL=$(aws lambda get-function-url-config --function-name $FUNCTION_NAME | jq -r '.FunctionUrl')
fi

echo ""
echo "============================================"
echo "Deployment Complete!"
echo "============================================"
echo ""
echo "Lambda Function Name: $FUNCTION_NAME"
echo "Function URL: $FUNCTION_URL"
echo ""
echo "To test the function, run:"
echo "aws lambda invoke --function-name $FUNCTION_NAME response.json"
echo ""
echo "Or open the dashboard at: dashboard/index.html"
echo "And use the Function URL: $FUNCTION_URL"
echo ""
echo "============================================"

# Clean up
rm -f /tmp/trust-policy.json /tmp/audit-policy.json

echo ""
echo "Deployment files have been created. You can delete lambda-package/ if desired."
echo ""
