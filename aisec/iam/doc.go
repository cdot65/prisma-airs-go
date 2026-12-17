// Package iam provides the canonical Strata Cloud Manager (SCM) IAM client
// for managing tenant scopes (/iam/v1/scopes) and access policies
// (/iam/v1/access_policies).
//
// Credentials resolve in order: constructor options, PANW_IAM_* environment
// variables, then PANW_MGMT_* fallback environment variables. Every API call
// sends the resolved tenant ID via the x-tsg-id header (never sent to the
// OAuth2 token endpoint).
package iam
