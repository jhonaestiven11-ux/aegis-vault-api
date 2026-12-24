# Aegis Vault API

A security-first **FastAPI** backend designed for private document storage and retrieval on **AWS**, built with **DevSecOps pipelines**, **Infrastructure as Code (Terraform)**, and **container hardening** following industry best practices.

![CI](https://github.com/jhonaestiven11-ux/aegis-vault-api/actions/workflows/ci.yaml/badge.svg)
![Security Scan](https://github.com/jhonaestiven11-ux/aegis-vault-api/actions/workflows/security.yaml/badge.svg)

---

## Architecture Overview

- **API Layer:** FastAPI (Python 3.12) packaged in a hardened Docker container.
- **Compute & Access:** AWS EC2 (`us-east-2`) accessed exclusively via **AWS Systems Manager (SSM) Session Manager** — no SSH port `22` exposed.
- **Identity & Storage:** Private **Amazon S3** bucket accessed through an **IAM Role** with temporary **STS** credentials (no static access keys in code or environment) and **presigned URLs** for private downloads.
- **Infrastructure as Code:** Reproducible AWS infrastructure defined and validated in **Terraform** (`terraform/`).
- **Observability & FinOps:** **CloudWatch** alarms (`aegis-ec2-high-cpu`) with **SNS** email alerts, **CloudTrail** management-event auditing, and **AWS Budgets / Cost Explorer** tagging for cost tracking.

```mermaid
flowchart LR
    User["Client / Swagger"] -->|HTTPS / HTTP :8000| SG["Security Group<br/>(No Port 22)"]
    SG --> EC2["AWS EC2 (us-east-2)<br/>IMDSv2 Required"]
    EC2 --> Docker["FastAPI Container<br/>(python:3.12-slim / non-root)"]
    Docker --> IAM["IAM Role (STS)<br/>No Static Keys"]
    IAM --> S3["Private Amazon S3<br/>(Presigned URLs)"]

    Admin["Admin / Dev"] -.->|SSM Session Manager| EC2
    EC2 -.->|Metrics| CW["CloudWatch + SNS"]
    GHA["GitHub Actions<br/>(Bandit + Trivy)"] -.->|CI/CD Security Gate| Docker
    TF["Terraform (IaC)"] -.->|Provisions| EC2
```

### Repository Structure

```text
aegis-vault-api/
├── .github/workflows/
│   ├── ci.yaml              # Automated lint & Docker build
│   └── security.yaml        # Parallel Bandit (SAST) & Trivy (SCA/Container) gates
├── app/                     # FastAPI application source code
├── terraform/               # Infrastructure as Code (AWS)
│   ├── .terraform.lock.hcl  # Pinned provider versions & checksums
│   ├── providers.tf         # AWS provider (v5.x) & FinOps default_tags
│   ├── variables.tf         # Parameterized region, environment & instance type
│   ├── main.tf              # VPC/AMI lookups, SG, IAM Role/Profile & EC2 (IMDSv2)
│   └── outputs.tf           # Instance ID, Public IP & Security Group ID
├── Dockerfile               # Hardened python:3.12-slim non-root container
├── docker-compose.yaml      # Local development stack
├── requirements.txt         # Patched Python dependencies
├── .env.example             # Sample environment variables (no secrets)
└── .gitignore               # Protects .env, .terraform/, and *.tfstate