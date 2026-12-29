# Keys in AWS Secrets Manager

ZTG reads a connector's key from your AWS account for each call and forgets it afterwards. Two identities take part:

- **ZTG's own login.** It can do nothing but take on the role below.
- **A role that may read this one secret.** It asks for the external ID of your gateway, so nobody else's ZTG can use it.

You need the [AWS CLI](https://aws.amazon.com/cli/), signed in to your account as somebody who may manage IAM. The names below are examples. The commands follow one another in one terminal.

## 1. Store the key

In the AWS console, open **Secrets Manager → Store a new secret → Other type of secret → Plaintext**. Remove what is there, paste only the key, and call the secret `ztg/stripe`. It must not be JSON.

```sh
export AWS_REGION=us-east-1     # where you stored it
SECRET=$(aws secretsmanager describe-secret --secret-id ztg/stripe --query ARN --output text)
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
```

## 2. Make ZTG's login

```sh
aws iam create-user --user-name ztg
aws iam put-user-policy --user-name ztg --policy-name take-on-roles --policy-document "{
  \"Version\": \"2012-10-17\",
  \"Statement\": [{\"Effect\": \"Allow\", \"Action\": \"sts:AssumeRole\", \"Resource\": \"arn:aws:iam::$ACCOUNT:role/ztg-stripe\"}]
}"
```

If ZTG runs in AWS, give its server or container a role with this policy instead. It then needs no key of its own, and you skip step 4.

## 3. Make the role

The external ID is in the ZTG console, under **Connectors → Add connector → How to set up the role in AWS**.

```sh
EXTERNAL_ID=paste-it-here
aws iam create-role --role-name ztg-stripe --assume-role-policy-document "{
  \"Version\": \"2012-10-17\",
  \"Statement\": [{\"Effect\": \"Allow\", \"Principal\": {\"AWS\": \"arn:aws:iam::$ACCOUNT:user/ztg\"},
    \"Action\": \"sts:AssumeRole\", \"Condition\": {\"StringEquals\": {\"sts:ExternalId\": \"$EXTERNAL_ID\"}}}]
}"
aws iam put-role-policy --role-name ztg-stripe --policy-name read-the-key --policy-document "{
  \"Version\": \"2012-10-17\",
  \"Statement\": [{\"Effect\": \"Allow\", \"Action\": \"secretsmanager:GetSecretValue\", \"Resource\": \"$SECRET\"}]
}"
```

A secret that is encrypted with a KMS key of your own also needs `kms:Decrypt` for that key.

## 4. Give ZTG its login

```sh
aws iam create-access-key --user-name ztg
```

This shows the access key once. Put it into `deploy/oss/.env`, and restart ZTG from `deploy/oss`:

```sh
ZTG_AWS_ACCESS_KEY_ID=AKIA…
ZTG_AWS_SECRET_ACCESS_KEY=…
```

```sh
docker compose up -d --wait
```

## 5. Add the connector

Choose **AWS Secrets Manager** and enter both ARNs:

```sh
echo "$SECRET"; echo "arn:aws:iam::$ACCOUNT:role/ztg-stripe"
```

ZTG reads the key at once and says what is wrong if it cannot. AWS can take about a minute until a new user or role works. CloudTrail shows each time ZTG reads the key, under a session name that starts with `ztg-`.

To take ZTG's access away, delete the role.

## Check it without ZTG running

This test reads the secret, and then makes sure that the role refuses another external ID:

```sh
AWS_ACCESS_KEY_ID=… AWS_SECRET_ACCESS_KEY=… ZTG_TEST_AWS_SECRET_ARN="$SECRET" \
ZTG_TEST_AWS_ROLE_ARN="arn:aws:iam::$ACCOUNT:role/ztg-stripe" ZTG_TEST_AWS_EXTERNAL_ID="$EXTERNAL_ID" \
  go test -count=1 -v -run TestAWSAccount ./internal/secrets
```
