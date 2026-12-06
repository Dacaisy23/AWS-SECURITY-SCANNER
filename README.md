# AWS Misconfiguration Scanner

A simple CLI app that scans your AWS account for common security misconfigurations.

This is a mini CSPM (Cloud Security Posture Management) tool. It checks your cloud setup against security best practices and reports what is misconfigured.

## What It Checks

| Check | Description |
| --- | --- |
| S3 Public Buckets | Finds S3 buckets that are public |
| S3 Unencrypted Buckets | Finds S3 buckets without encryption |
| EC2 SSH Open (22) | Finds security groups with SSH open to the world (0.0.0.0/0) |
| EC2 HTTP Open (80) | Finds security groups with HTTP open to the world (0.0.0.0/0) |

