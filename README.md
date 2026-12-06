# AWS Security Scanner

A simple Python tool that scans your AWS account for common security misconfigurations and shows PASS / FAIL results in a table.

Built with Python.

## What It Checks

| Check | What It Does |
| --- | --- |
| S3 Public Buckets | Finds buckets that are publicly readable |
| S3 Unencrypted Buckets | Finds buckets without encryption |
| S3 Versioning | Finds buckets without versioning enabled |
| SSH Open (Port 22) | Finds security groups allowing SSH from 0.0.0.0/0 |
| HTTP Open (Port 80) | Finds security groups allowing HTTP from 0.0.0.0/0 |
| SG All Ports Open | Finds security groups with 0-65535 open to the world |
| EBS Encryption | Checks if EBS encryption by default is enabled |
| Root MFA | Checks if Root account has MFA enabled |
