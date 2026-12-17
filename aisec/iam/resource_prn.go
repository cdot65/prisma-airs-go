package iam

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/cdot65/prisma-airs-go/aisec"
)

var (
	scopeNamePattern      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	accessPolicyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
)

func invalidInput(message string) error {
	return aisec.NewAISecSDKError(message, aisec.UserRequestPayloadError)
}

func validateTSGID(tsgID string) error {
	if len(tsgID) == 0 || len(tsgID) > 32 {
		return invalidInput("invalid TSG ID")
	}
	for i := 0; i < len(tsgID); i++ {
		if tsgID[i] < '0' || tsgID[i] > '9' {
			return invalidInput("invalid TSG ID")
		}
	}
	return nil
}

// ValidateScopeName checks that name satisfies SCM's IAM scope-name path grammar.
// Composite display IDs (name:tsg) and path-traversal segments are rejected
// without echoing the supplied input.
func ValidateScopeName(name string) error {
	if !scopeNamePattern.MatchString(name) {
		return invalidInput("expected an IAM scope name, not a composite scope ID")
	}
	return nil
}

// ValidateAccessPolicyID checks that id is a valid IAM access policy identifier
// (UUID or ASCII identifier segment starting with an alphanumeric character).
// Errors never echo the supplied value.
func ValidateAccessPolicyID(id string) error {
	if !accessPolicyIDPattern.MatchString(id) {
		return invalidInput("invalid access policy ID")
	}
	return nil
}

// TenantResourcePRN formats a tenant-root IAM resource PRN ("prn:<tsgID>::::").
// Errors never echo the supplied tenant ID.
func TenantResourcePRN(tsgID string) (string, error) {
	if err := validateTSGID(tsgID); err != nil {
		return "", err
	}
	return "prn:" + tsgID + "::::", nil
}

// ScopeResourcePRN formats a scope-targeted IAM resource PRN ("prn:<tsgID>::::<scopeName>").
// Validates both tsgID and scopeName locally without echoing supplied values.
func ScopeResourcePRN(tsgID, scopeName string) (string, error) {
	if err := validateTSGID(tsgID); err != nil {
		return "", err
	}
	if err := ValidateScopeName(scopeName); err != nil {
		return "", err
	}
	return "prn:" + tsgID + "::::" + scopeName, nil
}

func validateNonBlankToken(value, message string) error {
	if value == "" || strings.TrimSpace(value) != value {
		return invalidInput(message)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return invalidInput(message)
		}
	}
	return nil
}

func validateResourceBinding(resourceType, resourceID string) error {
	if err := validateNonBlankToken(resourceType, "scope resource type must be a non-blank token"); err != nil {
		return err
	}
	if resourceType == string(ResourceTypeAIRSWorkspace) {
		if !aisec.IsValidUUID(resourceID) {
			return invalidInput("airs_workspace resource_id must be a valid workspace UUID")
		}
		return nil
	}
	return validateNonBlankToken(resourceID, "scope resource ID must be a non-blank token")
}
