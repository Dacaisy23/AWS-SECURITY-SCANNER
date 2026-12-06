from rich.console import Console
from rich.table import Table
console = Console()
import boto3
s3 = boto3.client('s3', region_name='us-east-1', endpoint_url='http://127.0.0.1:5000', aws_access_key_id='test', aws_secret_access_key='test')
s3.create_bucket(Bucket='public-bucket')
s3.put_bucket_acl(Bucket='public-bucket', ACL='public-read')
ec2 = boto3.client('ec2', region_name='us-east-1', endpoint_url='http://127.0.0.1:5000', aws_access_key_id='test', aws_secret_access_key='test')
iam = boto3.client('iam', region_name='us-east-1', endpoint_url='http://127.0.0.1:5000', aws_access_key_id='test', aws_secret_access_key='test')
cloudtrail = boto3.client('cloudtrail', region_name='us-east-1', endpoint_url='http://127.0.0.1:5000', aws_access_key_id='test', aws_secret_access_key='test')
rds = boto3.client('rds', region_name='us-east-1', endpoint_url='http://127.0.0.1:5000', aws_access_key_id='test', aws_secret_access_key='test')
vpcs = ec2.describe_vpcs()['Vpcs']
vpc_id = vpcs[0]['VpcId']
existing = [s for s in ec2.describe_security_groups()['SecurityGroups'] if s['GroupName'] == 'bad-sg']
if existing: ec2.delete_security_group(GroupId=existing[0]['GroupId'])
sg = ec2.create_security_group(GroupName='bad-sg', Description='bad', VpcId=vpc_id)
sg_id = sg['GroupId']
ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[{'IpProtocol': 'tcp', 'FromPort': 22, 'ToPort': 22, 'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}])
ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[{'IpProtocol': 'tcp', 'FromPort': 80, 'ToPort': 80, 'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}])
sgs = ec2.describe_security_groups()['SecurityGroups']
open_ssh = [s['GroupName'] for s in sgs if any(p.get('FromPort') == 22 and r.get('CidrIp') == '0.0.0.0/0' for p in s['IpPermissions'] for r in p.get('IpRanges', []))]
print("OPEN SSH (port 22 to world):", open_ssh)
open_http = [s['GroupName'] for s in sgs if any(p.get('FromPort') == 80 and r.get('CidrIp') == '0.0.0.0/0' for p in s['IpPermissions'] for r in p.get('IpRanges', []))]
print("OPEN HTTP (port 80 to world):", open_http)
print("=== AWS SECURITY SCAN ===")
buckets = s3.list_buckets()['Buckets']
print("Found buckets:", [b['Name'] for b in buckets])
public = [b['Name'] for b in buckets if any('AllUsers' in g.get('Grantee', {}).get('URI','') for g in s3.get_bucket_acl(Bucket=b['Name'])['Grants'])]
print("PUBLIC buckets:", public)
unencrypted = []
for b in buckets:
    try:
        s3.get_bucket_encryption(Bucket=b['Name'])
    except:
        unencrypted.append(b['Name'])
print("UNENCRYPTED buckets:", unencrypted)
print("Scan complete!")
table = Table(title="AWS SECURITY SCAN")
table.add_column("Check")
table.add_column("Result")

table.add_row("S3 Public Buckets", "FAIL - " + str(public) if public else "PASS")
table.add_row("S3 Unencrypted", "FAIL - " + str(unencrypted) if unencrypted else "PASS")
table.add_row("SSH Open (22)", "FAIL - " + str(open_ssh) if open_ssh else "PASS")
table.add_row("HTTP Open (80)", "FAIL - " + str(open_http) if open_http else "PASS")
# --- LEVEL 2 CHECKS ---
# 1. Root MFA
summary = iam.get_account_summary()["SummaryMap"]
mfa_enabled = summary.get("AccountMFAEnabled", 0)
table.add_row("Root MFA Enabled", "PASS" if mfa_enabled == 1 else "FAIL - Root has no MFA")

# 2. Password Policy
try:
    policy = iam.get_account_password_policy()["PasswordPolicy"]
    weak = policy.get("MinimumPasswordLength", 0) < 14
    table.add_row("IAM Password Policy", "FAIL - Min length < 14" if weak else "PASS")
except:
    table.add_row("IAM Password Policy", "FAIL - No password policy set")

# 3. CloudTrail
trails = cloudtrail.describe_trails()["trailList"]
if not trails:
    table.add_row("CloudTrail Enabled", "FAIL - No trails found")
else:
    table.add_row("CloudTrail Enabled", "PASS - " + str(len(trails)) + " trail(s)")

# 4. RDS Public
dbs = rds.describe_db_instances()["DBInstances"]
public_dbs = [d["DBInstanceIdentifier"] for d in dbs if d.get("PubliclyAccessible")]
table.add_row("RDS Public", "FAIL - " + str(public_dbs) if public_dbs else "PASS")
# ===== LEVEL 3 =====

# 5. Security Group - All ports open (0-65535)?
try:
    sgs = ec2.describe_security_groups()["SecurityGroups"]
    all_open = []
    for sg in sgs:
        for rule in sg["IpPermissions"]:
            if rule.get("FromPort") == 0 and rule.get("ToPort") == 65535:
                for ip in rule.get("IpRanges", []):
                    if ip.get("CidrIp") == "0.0.0.0/0":
                        all_open.append(sg["GroupName"])
    if all_open:
        table.add_row("SG All Ports Open", "FAIL - " + str(all_open))
    else:
        table.add_row("SG All Ports Open", "PASS - No SG has all ports open")
except Exception as e:
    table.add_row("SG All Ports Open", "ERROR - " + str(e))

# 6. S3 - Versioning enabled?
try:
    buckets = s3.list_buckets()["Buckets"]
    no_versioning = []
    for b in buckets:
        name = b["Name"]
        ver = s3.get_bucket_versioning(Bucket=name)
        if ver.get("Status") != "Enabled":
            no_versioning.append(name)
    if no_versioning:
        table.add_row("S3 Versioning", "FAIL - " + str(no_versioning))
    else:
        table.add_row("S3 Versioning", "PASS - All buckets have versioning")
except Exception as e:
    table.add_row("S3 Versioning", "ERROR - " + str(e))

# 7. EC2 - Unencrypted EBS volumes?
try:
    vols = ec2.describe_volumes()["Volumes"]
    unencrypted = [v["VolumeId"] for v in vols if not v["Encrypted"]]
    if unencrypted:
        table.add_row("EBS Encryption", "FAIL - " + str(unencrypted))
    else:
        table.add_row("EBS Encryption", "PASS - All volumes encrypted")
except Exception as e:
    table.add_row("EBS Encryption", "ERROR - " + str(e))
except Exception as e:
    table.add_row("EBS Encryption", "ERROR - " + str(e))
console.print(table)
