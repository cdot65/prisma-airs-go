package aisec

import (
	"regexp"
	"testing"
)

func TestConstants_Endpoints(t *testing.T) {
	if DefaultEndpoint != "https://service.api.aisecurity.paloaltonetworks.com" {
		t.Errorf("DefaultEndpoint = %q", DefaultEndpoint)
	}
	if DefaultMgmtEndpoint != "https://api.sase.paloaltonetworks.com/aisec" {
		t.Errorf("DefaultMgmtEndpoint = %q", DefaultMgmtEndpoint)
	}
	if DefaultTokenEndpoint != "https://auth.apps.paloaltonetworks.com/oauth2/access_token" {
		t.Errorf("DefaultTokenEndpoint = %q", DefaultTokenEndpoint)
	}
	if DefaultModelSecDataEndpoint != "https://api.sase.paloaltonetworks.com/aims/data" {
		t.Errorf("DefaultModelSecDataEndpoint = %q", DefaultModelSecDataEndpoint)
	}
	if DefaultModelSecMgmtEndpoint != "https://api.sase.paloaltonetworks.com/aims/mgmt" {
		t.Errorf("DefaultModelSecMgmtEndpoint = %q", DefaultModelSecMgmtEndpoint)
	}
	if DefaultRedTeamDataEndpoint != "https://api.sase.paloaltonetworks.com/ai-red-teaming/data-plane" {
		t.Errorf("DefaultRedTeamDataEndpoint = %q", DefaultRedTeamDataEndpoint)
	}
	if DefaultRedTeamMgmtEndpoint != "https://api.sase.paloaltonetworks.com/ai-red-teaming/mgmt-plane" {
		t.Errorf("DefaultRedTeamMgmtEndpoint = %q", DefaultRedTeamMgmtEndpoint)
	}
}

func TestConstants_RegionalEndpoints(t *testing.T) {
	if AIRSEndpoints.US != "https://service.api.aisecurity.paloaltonetworks.com" {
		t.Errorf("US = %q", AIRSEndpoints.US)
	}
	if AIRSEndpoints.EU != "https://service-de.api.aisecurity.paloaltonetworks.com" {
		t.Errorf("EU = %q", AIRSEndpoints.EU)
	}
	if AIRSEndpoints.India != "https://service-in.api.aisecurity.paloaltonetworks.com" {
		t.Errorf("India = %q", AIRSEndpoints.India)
	}
	if AIRSEndpoints.Singapore != "https://service-sg.api.aisecurity.paloaltonetworks.com" {
		t.Errorf("Singapore = %q", AIRSEndpoints.Singapore)
	}
}

func TestConstants_ContentLimits(t *testing.T) {
	if MaxContentPromptLength != 2*1024*1024 {
		t.Errorf("MaxContentPromptLength = %d", MaxContentPromptLength)
	}
	if MaxContentResponseLength != 2*1024*1024 {
		t.Errorf("MaxContentResponseLength = %d", MaxContentResponseLength)
	}
	if MaxContentContextLength != 100*1024*1024 {
		t.Errorf("MaxContentContextLength = %d", MaxContentContextLength)
	}
}

func TestConstants_BatchLimits(t *testing.T) {
	if MaxNumberOfScanIDs != 5 {
		t.Errorf("MaxNumberOfScanIDs = %d", MaxNumberOfScanIDs)
	}
	if MaxNumberOfReportIDs != 5 {
		t.Errorf("MaxNumberOfReportIDs = %d", MaxNumberOfReportIDs)
	}
	if MaxNumberOfBatchScanObjects != 20 {
		t.Errorf("MaxNumberOfBatchScanObjects = %d, want 20", MaxNumberOfBatchScanObjects)
	}
}

func TestConstants_Retry(t *testing.T) {
	if MaxNumberOfRetries != 5 {
		t.Errorf("MaxNumberOfRetries = %d", MaxNumberOfRetries)
	}
	if DefaultMaxResponseBytes != 16<<20 {
		t.Errorf("DefaultMaxResponseBytes = %d, want %d", DefaultMaxResponseBytes, 16<<20)
	}
	if DefaultMaxErrorBodyBytes != 1<<20 {
		t.Errorf("DefaultMaxErrorBodyBytes = %d, want %d", DefaultMaxErrorBodyBytes, 1<<20)
	}
	expected := []int{429, 500, 502, 503, 504}
	if len(HTTPForceRetryStatusCodes) != len(expected) {
		t.Fatalf("HTTPForceRetryStatusCodes len = %d", len(HTTPForceRetryStatusCodes))
	}
	for i, code := range expected {
		if HTTPForceRetryStatusCodes[i] != code {
			t.Errorf("HTTPForceRetryStatusCodes[%d] = %d, want %d", i, HTTPForceRetryStatusCodes[i], code)
		}
	}
}

func TestConstants_Headers(t *testing.T) {
	if HeaderAPIKey != "x-pan-token" {
		t.Errorf("HeaderAPIKey = %q", HeaderAPIKey)
	}
	if HeaderAuthToken != "Authorization" {
		t.Errorf("HeaderAuthToken = %q", HeaderAuthToken)
	}
	if PayloadHash != "x-payload-hash" {
		t.Errorf("PayloadHash = %q", PayloadHash)
	}
	if HeaderWorkspaceID != "x-workspace-id" {
		t.Errorf("HeaderWorkspaceID = %q", HeaderWorkspaceID)
	}
	if DefaultWorkspaceID != "workspace_default" {
		t.Errorf("DefaultWorkspaceID = %q", DefaultWorkspaceID)
	}
	if MgmtExceptionPatternPath != "/v1/mgmt/exceptionpattern" {
		t.Errorf("MgmtExceptionPatternPath = %q", MgmtExceptionPatternPath)
	}
}

func TestConstants_ScanPaths(t *testing.T) {
	if SyncScanPath != "/v1/scan/sync/request" {
		t.Errorf("SyncScanPath = %q", SyncScanPath)
	}
	if AsyncScanPath != "/v1/scan/async/request" {
		t.Errorf("AsyncScanPath = %q", AsyncScanPath)
	}
	if ScanResultsPath != "/v1/scan/results" {
		t.Errorf("ScanResultsPath = %q", ScanResultsPath)
	}
	if ScanReportsPath != "/v1/scan/reports" {
		t.Errorf("ScanReportsPath = %q", ScanReportsPath)
	}
}

func TestConstants_Version(t *testing.T) {
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(Version) {
		t.Errorf("Version = %q, want MAJOR.MINOR.PATCH", Version)
	}
	if want := "PAN-AIRS/" + Version + "-go-sdk"; UserAgent != want {
		t.Errorf("UserAgent = %q, want %q", UserAgent, want)
	}
}

func TestConstants_ModelInventoryAndCustomRules(t *testing.T) {
	for _, tc := range []struct{ name, got, want string }{
		{"ModelSecModelsPath", ModelSecModelsPath, "/v1/models"},
		{"ModelSecModelVersionsPath", ModelSecModelVersionsPath, "/v1/model-versions"},
		{"ModelSecCustomRulesPath", ModelSecCustomRulesPath, "/v1/custom-rules"},
		{"ModelSecArtifactScansPath", ModelSecArtifactScansPath, "/v1/artifact-scans"},
		{"ModelSecArtifactsPath", ModelSecArtifactsPath, "/v1/artifacts"},
		{"ModelSecSupplyChainSecurityGroupsPath", ModelSecSupplyChainSecurityGroupsPath, "/v1/supply-chain-security-groups"},
		{"ModelSecArtifactOverridesPath", ModelSecArtifactOverridesPath, "/v1/artifact-overrides"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s=%q;want %q", tc.name, tc.got, tc.want)
		}
	}
}

func TestConstants_AdaptersAndNetworkBroker(t *testing.T) {
	for _, tc := range []struct{ name, got, want string }{
		{"RedTeamAdaptersPath", RedTeamAdaptersPath, "/v1/adapters"},
		{"RedTeamChannelsPath", RedTeamChannelsPath, "/v1/channels"},
		{"DefaultRedTeamBrokerEndpoint", DefaultRedTeamBrokerEndpoint, "https://api.sase.paloaltonetworks.com/ai-red-teaming/data-plane/network-broker"},
		{"EnvRedTeamBrokerEndpoint", EnvRedTeamBrokerEndpoint, "PANW_RED_TEAM_BROKER_ENDPOINT"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s=%q;want %q", tc.name, tc.got, tc.want)
		}
	}
}

func TestConstants_CurrentRedTeamReports(t *testing.T) {
	for _, tc := range []struct{ name, got, want string }{
		{"RedTeamLanguagesPath", RedTeamLanguagesPath, "/v1/languages"},
		{"RedTeamGoalCategoriesPath", RedTeamGoalCategoriesPath, "/v1/goal-categories"},
		{"RedTeamReportV2Path", RedTeamReportV2Path, "/v2/report"},
		{"RedTeamTargetProfileErrorLogPath", RedTeamTargetProfileErrorLogPath, "/v1/error-log/target-profile"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s=%q;want %q", tc.name, tc.got, tc.want)
		}
	}
}

func TestConstants_Gateway(t *testing.T) {
	for _, tc := range []struct{ name, got, want string }{
		{"DefaultGatewayDataEndpoint", DefaultGatewayDataEndpoint, "https://api.apps.paloaltonetworks.com/ai_gw/v2"},
		{"DefaultGatewayAdminEndpoint", DefaultGatewayAdminEndpoint, "https://api.apps.paloaltonetworks.com/ai_gw/admin/v2"},
		{"EnvGatewayDataEndpoint", EnvGatewayDataEndpoint, "PANW_AI_GW_DATA_ENDPOINT"},
		{"EnvGatewayAdminEndpoint", EnvGatewayAdminEndpoint, "PANW_AI_GW_ADMIN_ENDPOINT"},
		{"HeaderTsgID", HeaderTsgID, "x-tsg-id"},
		{"GatewayGuardrailsPath", GatewayGuardrailsPath, "/guardrails"},
		{"GatewayOrgGuardrailsPath", GatewayOrgGuardrailsPath, "/guardrails"},
		{"GatewayConfigsPath", GatewayConfigsPath, "/configs"},
		{"GatewayIntegrationsPath", GatewayIntegrationsPath, "/integrations"},
		{"GatewayProvidersPath", GatewayProvidersPath, "/providers"},
		{"GatewayMCPIntegrationsPath", GatewayMCPIntegrationsPath, "/mcp-integrations"},
		{"GatewayMCPServersPath", GatewayMCPServersPath, "/mcp-servers"},
		{"GatewayAPIKeysPath", GatewayAPIKeysPath, "/api-keys"},
		{"GatewayUsageLimitsPath", GatewayUsageLimitsPath, "/policies/usage-limits"},
		{"GatewayRateLimitsPath", GatewayRateLimitsPath, "/policies/rate-limits"},
		{"GatewaySecretReferencesPath", GatewaySecretReferencesPath, "/secret-references"},
		{"GatewayDeploymentsPath", GatewayDeploymentsPath, "/deployments"},
		{"GatewayEgressAllowlistPath", GatewayEgressAllowlistPath, "/egress-allowlist"},
		{"GatewayAccessPoliciesPath", GatewayAccessPoliciesPath, "/policies/access"},
		{"GatewayInferenceMessagesPath", GatewayInferenceMessagesPath, "/messages"},
		{"GatewayInferenceCountTokensPath", GatewayInferenceCountTokensPath, "/messages/count_tokens"},
		{"GatewayInferenceDecisionsPath", GatewayInferenceDecisionsPath, "/decisions"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s=%q;want%q", tc.name, tc.got, tc.want)
		}
	}
}

func TestConstants_AgentGuard(t *testing.T) {
	for _, tc := range []struct{ name, got, want string }{
		{"EnvAgentGuardClientID", EnvAgentGuardClientID, "PANW_AGENT_GUARD_CLIENT_ID"},
		{"EnvAgentGuardClientSecret", EnvAgentGuardClientSecret, "PANW_AGENT_GUARD_CLIENT_SECRET"},
		{"EnvAgentGuardTsgID", EnvAgentGuardTsgID, "PANW_AGENT_GUARD_TSG_ID"},
		{"EnvAgentGuardTokenEndpoint", EnvAgentGuardTokenEndpoint, "PANW_AGENT_GUARD_TOKEN_ENDPOINT"},
		{"EnvAgentGuardDataEndpoint", EnvAgentGuardDataEndpoint, "PANW_AGENT_GUARD_DATA_ENDPOINT"},
		{"EnvAgentGuardMgmtEndpoint", EnvAgentGuardMgmtEndpoint, "PANW_AGENT_GUARD_MGMT_ENDPOINT"},
		{"AgentGuardScansPath", AgentGuardScansPath, "/v1/scans"},
		{"AgentGuardScanCSVPath", AgentGuardScanCSVPath, "/v1/scans/csv"},
		{"AgentGuardScanLookupPath", AgentGuardScanLookupPath, "/v1/scans/lookup"},
		{"AgentGuardUploadURLPath", AgentGuardUploadURLPath, "/v1/scans/upload-url"},
		{"AgentGuardRuleStatsPath", AgentGuardRuleStatsPath, "/v1/stats/rules"},
		{"AgentGuardScanStatsPath", AgentGuardScanStatsPath, "/v1/stats/scans"},
		{"AgentGuardInstancesPath", AgentGuardInstancesPath, "/v1/instances"},
		{"AgentGuardRulesPath", AgentGuardRulesPath, "/v1/rules"},
		{"AgentGuardRuleInstancesPath", AgentGuardRuleInstancesPath, "/v1/rule-instances"},
		{"AgentGuardSkillOverridesPath", AgentGuardSkillOverridesPath, "/v1/skill-overrides"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s=%q; want %q", tc.name, tc.got, tc.want)
		}
	}
}

func TestConstants_IAM(t *testing.T) {
	for _, tc := range []struct{ name, got, want string }{
		{"DefaultIAMEndpoint", DefaultIAMEndpoint, "https://api.apps.paloaltonetworks.com/iam/v1"},
		{"EnvIAMEndpoint", EnvIAMEndpoint, "PANW_IAM_ENDPOINT"},
		{"EnvIAMClientID", EnvIAMClientID, "PANW_IAM_CLIENT_ID"},
		{"EnvIAMClientSecret", EnvIAMClientSecret, "PANW_IAM_CLIENT_SECRET"},
		{"EnvIAMTsgID", EnvIAMTsgID, "PANW_IAM_TSG_ID"},
		{"EnvIAMTokenEndpoint", EnvIAMTokenEndpoint, "PANW_IAM_TOKEN_ENDPOINT"},
		{"IAMScopesPath", IAMScopesPath, "/scopes"},
		{"IAMAccessPoliciesPath", IAMAccessPoliciesPath, "/access_policies"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s=%q; want %q", tc.name, tc.got, tc.want)
		}
	}
}

func TestConstants_WorkspaceService(t *testing.T) {
	for _, tc := range []struct{ name, got, want string }{
		{"DefaultWorkspaceServiceEndpoint", DefaultWorkspaceServiceEndpoint, "https://api.sase.paloaltonetworks.com/airs/workspace/v1"},
		{"EnvWorkspaceServiceEndpoint", EnvWorkspaceServiceEndpoint, "PANW_WORKSPACE_SERVICE_ENDPOINT"},
		{"WorkspaceServiceWorkspacesPath", WorkspaceServiceWorkspacesPath, "/workspaces"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s=%q; want %q", tc.name, tc.got, tc.want)
		}
	}
}

func TestConstants_DLP(t *testing.T) {
	for _, tc := range []struct{ name, got, want string }{
		{"DefaultDLPEndpoint", DefaultDLPEndpoint, "https://api.dlp.paloaltonetworks.com"},
		{"EnvDLPEndpoint", EnvDLPEndpoint, "PANW_MGMT_DLP_ENDPOINT"},
		{"EnvDLPAPIEndpoint", EnvDLPAPIEndpoint, "PANW_DLP_ENDPOINT"},
		{"EnvDLPClientID", EnvDLPClientID, "PANW_DLP_CLIENT_ID"},
		{"EnvDLPClientSecret", EnvDLPClientSecret, "PANW_DLP_CLIENT_SECRET"},
		{"EnvDLPTsgID", EnvDLPTsgID, "PANW_DLP_TSG_ID"},
		{"EnvDLPTokenEndpoint", EnvDLPTokenEndpoint, "PANW_DLP_TOKEN_ENDPOINT"},
		{"DLPPeripheralsPath", DLPPeripheralsPath, "/v2/api/peripherals"},
		{"DLPOcrEnablementPath", DLPOcrEnablementPath, "/v2/api/ocr"},
		{"DLPEndpointPoliciesPath", DLPEndpointPoliciesPath, "/v2/api/endpoint-policies"},
		{"DLPDocumentTypesPath", DLPDocumentTypesPath, "/v2/api/document-types"},
		{"DLPEdmDatasetsPath", DLPEdmDatasetsPath, "/v2/api/edm-datasets"},
		{"DLPReportsPath", DLPReportsPath, "/v1/public/report"},
		{"DLPIncidentsPath", DLPIncidentsPath, "/v4/api/incidents"},
		{"DLPLegacyIncidentsV1Path", DLPLegacyIncidentsV1Path, "/v1/api/incidents"},
		{"DLPLegacyIncidentsV2Path", DLPLegacyIncidentsV2Path, "/v2/api/incidents"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s=%q; want %q", tc.name, tc.got, tc.want)
		}
	}
}
