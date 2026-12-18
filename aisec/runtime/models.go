package runtime

import (
	"fmt"

	"github.com/cdot65/prisma-airs-go/aisec/internal"
)

import "encoding/json"

// ListOpts are common pagination options.
type ListOpts struct {
	Limit  int
	Offset int
}

// --- Action enum types ---

// ProfileAction represents a security profile action value.
type ProfileAction string

const (
	ProfileActionAllow    ProfileAction = "allow"
	ProfileActionBlock    ProfileAction = "block"
	ProfileActionAlert    ProfileAction = "alert"
	ProfileActionDisabled ProfileAction = ""
)

// ToxicContentAction represents a compound action for toxic content categories.
type ToxicContentAction string

const (
	ToxicContentHighBlockModerateAllow ToxicContentAction = "high:block, moderate:allow"
	ToxicContentHighBlockModerateBlock ToxicContentAction = "high:block, moderate:block"
	ToxicContentHighAllowModerateAllow ToxicContentAction = "high:allow, moderate:allow"
)

// Prompt injection mode values for ModelProtectionConfig.Mode.
// Mode is an open-ended string so future API modes round-trip unchanged.
const (
	PromptInjectionModeStandard = "standard"
	PromptInjectionModeCustom   = "custom"
)

// Known prompt injection sub-category identifiers for PICategoryConfig.Category.
// Category is an open-ended string so future API categories round-trip unchanged.
const (
	PICategoryGoalRedirectionAndSocialEngineering = "goal_redirection_and_social_engineering"
	PICategoryPromptObfuscation                   = "prompt_obfuscation"
	PICategoryModelContextExposure                = "model_context_exposure"
	PICategoryResourceOverconsumptionRequest      = "resource_overconsumption_request"
	PICategoryRepeatedTokenRisk                   = "repeated_token_risk"
	PICategoryOtherAdversarialPromptAttacks       = "other_adversarial_prompt_attacks"
)

// --- Policy nested types (AIProfileObject.policy) ---

// LatencyConfig holds latency configuration for an AI security profile.
type LatencyConfig struct {
	ProfileJSON         `json:"-"`
	InlineTimeoutAction ProfileAction `json:"inline-timeout-action,omitempty"`
	MaxInlineLatency    int32         `json:"max-inline-latency,omitempty"`
}

// ToxicCategoryConfig holds per-category toxic content configuration.
type ToxicCategoryConfig struct {
	SeverityByConfidence *SeverityByConfidence `json:"severity-by-confidence,omitempty"`
	ProfileJSON          `json:"-"`
	Category             string `json:"category"`
	Action               string `json:"action"`
}

// PICategoryConfig holds per-category prompt injection configuration.
type PICategoryConfig struct {
	ProfileJSON `json:"-"`
	Category    string        `json:"category"`
	Action      ProfileAction `json:"action"`
	Severity    string        `json:"severity,omitempty"`
}

// TopicRef references a custom topic by name, ID, and revision.
type TopicRef struct {
	Severity    string `json:"severity,omitempty"`
	ProfileJSON `json:"-"`
	TopicName   string `json:"topic_name"`
	TopicID     string `json:"topic_id"`
	Revision    int64  `json:"revision"`
}

// TopicArrayConfig holds a topic guardrail action + topic list.
type TopicArrayConfig struct {
	ProfileJSON `json:"-"`
	Action      ProfileAction `json:"action"`
	Topic       []TopicRef    `json:"topic" profile:"nullable"`
}

// DataLeakMember is a DLP data leak member entry.
type DataLeakMember struct {
	ProfileJSON `json:"-"`
	Text        string `json:"text"`
	ID          string `json:"id,omitempty"`
	Version     string `json:"version,omitempty"`
}

// DataLeakDetectionConfig holds data leak detection configuration.
type DataLeakDetectionConfig struct {
	ProfileJSON    `json:"-"`
	Member         []DataLeakMember `json:"member" profile:"nullable"`
	Action         ProfileAction    `json:"action"`
	MaskDataInline bool             `json:"mask-data-inline"`
}

// DatabaseSecurityConfig holds a database security CRUD action entry.
type DatabaseSecurityConfig struct {
	Severity    string `json:"severity,omitempty"`
	ProfileJSON `json:"-"`
	Name        string `json:"name"`
	Action      string `json:"action"`
}

// DataProtectionConfig holds data protection configuration.
type DataProtectionConfig struct {
	SourceCodeDetection *SourceCodeDetectionConfig `json:"source-code-detection,omitempty"`
	ProfileJSON         `json:"-"`
	DataLeakDetection   *DataLeakDetectionConfig `json:"data-leak-detection,omitempty"`
	DatabaseSecurity    []DatabaseSecurityConfig `json:"database-security,omitempty" profile:"nullable"`
}

// URLCategoryMember holds URL category member list.
type URLCategoryMember struct {
	ProfileJSON `json:"-"`
	Member      []string `json:"member,omitempty" profile:"nullable"`
}

// MaliciousCodeProtectionConfig holds malicious code protection configuration.
type MaliciousCodeProtectionConfig struct {
	Severity    string `json:"severity,omitempty"`
	ProfileJSON `json:"-"`
	Name        string `json:"name"`
	Action      string `json:"action"`
}

// AppProtectionConfig holds app protection URL category configuration.
type AppProtectionConfig struct {
	UrlDetectedSeverity     string `json:"url-detected-severity,omitempty"`
	ProfileJSON             `json:"-"`
	AlertURLCategory        *URLCategoryMember             `json:"alert-url-category,omitempty"`
	BlockURLCategory        *URLCategoryMember             `json:"block-url-category,omitempty"`
	AllowURLCategory        *URLCategoryMember             `json:"allow-url-category,omitempty"`
	DefaultURLCategory      *URLCategoryMember             `json:"default-url-category,omitempty"`
	UrlDetectedAction       string                         `json:"url-detected-action,omitempty"`
	MaliciousCodeProtection *MaliciousCodeProtectionConfig `json:"malicious-code-protection,omitempty"`
}

// ModelProtectionConfig holds model protection configuration.
type ModelProtectionConfig struct {
	Options              []json.RawMessage     `json:"options,omitempty"`
	SeverityByConfidence *SeverityByConfidence `json:"severity-by-confidence,omitempty"`
	Severity             string                `json:"severity,omitempty"`
	ProfileJSON          `json:"-"`
	Name                 string                `json:"name,omitempty"`
	Action               ProfileAction         `json:"action,omitempty"`
	Mode                 string                `json:"mode,omitempty"`
	PICategoryList       []PICategoryConfig    `json:"pi-category-list,omitempty"`
	ToxicCategoryList    []ToxicCategoryConfig `json:"toxic-category-list,omitempty"`
	// Upstream ModelProtectionObject places topic-list.items in a sibling
	// property named items. Preserve the intended topic-list wire format.
	TopicList []TopicArrayConfig `json:"topic-list,omitempty"`
}

// AgentProtectionConfig holds agent protection configuration.
type AgentProtectionConfig struct {
	Severity    string `json:"severity,omitempty"`
	ProfileJSON `json:"-"`
	Name        string        `json:"name"`
	Action      ProfileAction `json:"action"`
}

// ModelConfiguration holds the model-configuration section of a security profile.
type ModelConfiguration struct {
	EnableFullConversationInspection *bool `json:"enable-full-conversation-inspection,omitempty"`
	ProfileJSON                      `json:"-"`
	MaskDataInStorage                bool                    `json:"mask-data-in-storage"`
	Latency                          *LatencyConfig          `json:"latency,omitempty"`
	DataProtection                   *DataProtectionConfig   `json:"data-protection,omitempty"`
	AppProtection                    *AppProtectionConfig    `json:"app-protection,omitempty"`
	ModelProtection                  []ModelProtectionConfig `json:"model-protection,omitempty"`
	AgentProtection                  []AgentProtectionConfig `json:"agent-protection,omitempty"`
}

// AiSecurityProfileConfig is one entry in the ai-security-profiles array.
type AiSecurityProfileConfig struct {
	ContentTypeMode           string                     `json:"content-type-mode,omitempty"`
	ContentTypeConfigurations *ContentTypeConfigurations `json:"content-type-configurations,omitempty"`
	ProfileJSON               `json:"-"`
	ModelType                 string              `json:"model-type,omitempty"`
	ContentType               string              `json:"content-type,omitempty"`
	ModelConfiguration        *ModelConfiguration `json:"model-configuration,omitempty"`
}

// DLPDataProfileConfig is one entry in the dlp-data-profiles array.
type DLPDataProfileConfig struct {
	Description  string `json:"description,omitempty"`
	ProfileJSON  `json:"-"`
	Name         string         `json:"name,omitempty"`
	UUID         string         `json:"uuid,omitempty"`
	ID           string         `json:"id,omitempty"`
	Version      string         `json:"version,omitempty"`
	Rule1        map[string]any `json:"rule1,omitempty"`
	Rule2        map[string]any `json:"rule2,omitempty"`
	LogSeverity  string         `json:"log-severity,omitempty"`
	NonFileBased string         `json:"non-file-based,omitempty"`
	FileBased    string         `json:"file-based,omitempty"`
}

// ProfilePolicy is the typed policy object inside a SecurityProfile.
type ProfilePolicy struct {
	ProfileJSON        `json:"-"`
	DlpDataProfiles    []DLPDataProfileConfig    `json:"dlp-data-profiles,omitempty"`
	AiSecurityProfiles []AiSecurityProfileConfig `json:"ai-security-profiles,omitempty"`
}

// SecurityProfile represents an AI security profile.
type SecurityProfile struct {
	DLPTenantID    string `json:"dlp_tenant_id,omitempty"`
	CspID          string `json:"csp_id,omitempty"`
	TsgID          string `json:"tsg_id,omitempty"`
	ProfileJSON    `json:"-"`
	ProfileID      string         `json:"profile_id,omitempty"`
	ProfileName    string         `json:"profile_name,omitempty"`
	Revision       int32          `json:"revision,omitempty"`
	Active         bool           `json:"active"`
	Policy         *ProfilePolicy `json:"policy,omitempty"`
	CreatedBy      string         `json:"created_by,omitempty"`
	UpdatedBy      string         `json:"updated_by,omitempty"`
	LastModifiedTs string         `json:"last_modified_ts,omitempty"`
}

// SecurityProfileListResponse is the list response for profiles.
type SecurityProfileListResponse struct {
	ProfileJSON `json:"-"`
	Items       []SecurityProfile `json:"ai_profiles" profile:"nullable"`
	NextOffset  int               `json:"next_offset,omitempty"`
}

// CreateProfileRequest is the request to create a profile.
type CreateProfileRequest struct {
	DLPTenantID    string `json:"dlp_tenant_id,omitempty"`
	CspID          string `json:"csp_id,omitempty"`
	TsgID          string `json:"tsg_id,omitempty"`
	ProfileJSON    `json:"-"`
	ProfileID      string         `json:"profile_id,omitempty"`
	ProfileName    string         `json:"profile_name"`
	Policy         *ProfilePolicy `json:"policy,omitempty"`
	Revision       *int32         `json:"revision,omitempty"`
	Active         *bool          `json:"active,omitempty"`
	CreatedBy      string         `json:"created_by,omitempty"`
	UpdatedBy      string         `json:"updated_by,omitempty"`
	LastModifiedTs string         `json:"last_modified_ts,omitempty"`
}

// UpdateProfileRequest is the request to update a profile.
type UpdateProfileRequest struct {
	DLPTenantID    string `json:"dlp_tenant_id,omitempty"`
	CspID          string `json:"csp_id,omitempty"`
	TsgID          string `json:"tsg_id,omitempty"`
	ProfileJSON    `json:"-"`
	ProfileID      string         `json:"profile_id,omitempty"`
	ProfileName    string         `json:"profile_name,omitempty"`
	Policy         *ProfilePolicy `json:"policy,omitempty"`
	Revision       *int32         `json:"revision,omitempty"`
	Active         *bool          `json:"active,omitempty"`
	UpdatedBy      string         `json:"updated_by,omitempty"`
	CreatedBy      string         `json:"created_by,omitempty"`
	LastModifiedTs string         `json:"last_modified_ts,omitempty"`
}

// DeleteProfileResponse is the response from deleting a profile.
type DeleteProfileResponse struct {
	Message string          `json:"message,omitempty"`
	Payload []PolicyPayload `json:"payload,omitempty"`
}

// CustomTopic represents a custom detection topic.
type CustomTopic struct {
	TopicID        string   `json:"topic_id,omitempty"`
	TopicName      string   `json:"topic_name,omitempty"`
	Revision       int64    `json:"revision,omitempty"`
	Active         bool     `json:"active"`
	Description    string   `json:"description,omitempty"`
	Examples       []string `json:"examples,omitempty"`
	CreatedBy      string   `json:"created_by,omitempty"`
	UpdatedBy      string   `json:"updated_by,omitempty"`
	LastModifiedTs string   `json:"last_modified_ts,omitempty"`
	CreatedTs      string   `json:"created_ts,omitempty"`
}

// CustomTopicListResponse is the list response for topics.
type CustomTopicListResponse struct {
	Items      []CustomTopic `json:"custom_topics"`
	NextOffset int           `json:"next_offset,omitempty"`
}

// CreateTopicRequest is the request to create a topic.
type CreateTopicRequest struct {
	TopicID        string   `json:"topic_id,omitempty"`
	TopicName      string   `json:"topic_name"`
	Description    string   `json:"description,omitempty"`
	Examples       []string `json:"examples,omitempty"`
	Revision       *int64   `json:"revision,omitempty"`
	Active         *bool    `json:"active,omitempty"`
	CreatedBy      string   `json:"created_by,omitempty"`
	UpdatedBy      string   `json:"updated_by,omitempty"`
	LastModifiedTs string   `json:"last_modified_ts,omitempty"`
	CreatedTs      string   `json:"created_ts,omitempty"`
}

// UpdateTopicRequest is the request to update a topic.
type UpdateTopicRequest struct {
	TopicID        string   `json:"topic_id,omitempty"`
	TopicName      string   `json:"topic_name,omitempty"`
	Description    string   `json:"description,omitempty"`
	Examples       []string `json:"examples,omitempty"`
	Revision       *int64   `json:"revision,omitempty"`
	Active         *bool    `json:"active,omitempty"`
	UpdatedBy      string   `json:"updated_by,omitempty"`
	CreatedBy      string   `json:"created_by,omitempty"`
	LastModifiedTs string   `json:"last_modified_ts,omitempty"`
	CreatedTs      string   `json:"created_ts,omitempty"`
}

// DeleteTopicResponse is the response from deleting a topic.
type DeleteTopicResponse struct {
	Message string           `json:"message,omitempty"`
	Payload []ProfilePayload `json:"payload,omitempty"`
}

// PolicyPayload identifies a policy reported by a profile deletion.
type PolicyPayload struct {
	PolicyID   string `json:"policy_id,omitempty"`
	PolicyName string `json:"policy_name,omitempty"`
	Priority   int64  `json:"priority"`
}

// ProfilePayload identifies a profile reported by a topic deletion.
type ProfilePayload struct {
	ProfileID   string `json:"profile_id,omitempty"`
	ProfileName string `json:"profile_name,omitempty"`
	Revision    int64  `json:"revision"`
}

// ProfileListOpts extends profile pagination with revision selection.
type ProfileListOpts struct {
	ListOpts
	Latest *bool
}

// DeploymentProfileListOpts selects unactivated deployment profiles when set.
type DeploymentProfileListOpts struct {
	Unactivated *bool
}

// TokenTTLOpts controls the management-issued application token lifetime.
type TokenTTLOpts struct {
	Interval *int64
	Unit     string
}

// UpdateTopicFieldsRequest distinguishes omitted fields from explicit empty,
// zero, or false updates. A nil pointer omits the corresponding field.
type UpdateTopicFieldsRequest struct {
	TopicName   *string   `json:"topic_name,omitempty"`
	Description *string   `json:"description,omitempty"`
	Examples    *[]string `json:"examples,omitempty"`
	Revision    *int64    `json:"revision,omitempty"`
	Active      *bool     `json:"active,omitempty"`
	UpdatedBy   *string   `json:"updated_by,omitempty"`
}

// ApiKey represents an API key with all spec-defined fields.
type ApiKey struct {
	ApiKeyID             string `json:"api_key_id,omitempty"`
	ApiKeyLast8          string `json:"api_key_last8,omitempty"`
	ApiKeyName           string `json:"api_key_name,omitempty"`
	AuthCode             string `json:"auth_code,omitempty"`
	CspID                string `json:"csp_id,omitempty"`
	TsgID                string `json:"tsg_id,omitempty"`
	Expiration           string `json:"expiration,omitempty"`
	Revoked              bool   `json:"revoked"`
	RevokeReason         string `json:"revoke_reason,omitempty"`
	CustApp              string `json:"cust_app,omitempty"`
	CustEnv              string `json:"cust_env,omitempty"`
	CustAIAgentFramework string `json:"cust_ai_agent_framework,omitempty"`
	CustCloudProvider    string `json:"cust_cloud_provider,omitempty"`
	CreatedBy            string `json:"created_by,omitempty"`
	UpdatedBy            string `json:"updated_by,omitempty"`
	LastModifiedTS       string `json:"last_modified_ts,omitempty"`
	RotationTimeInterval int32  `json:"rotation_time_interval,omitempty"`
	RotationTimeUnit     string `json:"rotation_time_unit,omitempty"`
	DpName               string `json:"dp_name,omitempty"`
	Status               string `json:"status,omitempty"`
	ApiKey               string `json:"api_key,omitempty"`
	LicExpiration        string `json:"lic_expiration,omitempty"`
	AvgTextRecords       int32  `json:"avg_text_records,omitempty"`
	CreationTS           string `json:"creation_ts,omitempty"`
	CustomerAppID        string `json:"customer_appId,omitempty"`
}

// String formats ApiKey with ApiKey and AuthCode redacted.
func (k ApiKey) String() string {
	return fmt.Sprintf("runtime.ApiKey{ApiKeyID:%q, ApiKeyName:%q, ApiKeyLast8:%q, Status:%q, Revoked:%t, ApiKey:%q, AuthCode:%q}",
		k.ApiKeyID, k.ApiKeyName, k.ApiKeyLast8, k.Status, k.Revoked, internal.RedactSecret(k.ApiKey), internal.RedactSecret(k.AuthCode))
}

// GoString implements fmt.GoStringer with secret fields redacted.
func (k ApiKey) GoString() string { return k.String() }

// ApiKeyListResponse is the list response for API keys.
type ApiKeyListResponse struct {
	Items      []ApiKey `json:"api_keys"`
	NextOffset int      `json:"next_offset,omitempty"`
}

// CreateApiKeyRequest is the request to create an API key.
type CreateApiKeyRequest struct {
	ApiKeyName           string `json:"api_key_name"`
	AuthCode             string `json:"auth_code"`
	Revoked              bool   `json:"revoked"`
	CustApp              string `json:"cust_app"`
	CreatedBy            string `json:"created_by"`
	RotationTimeInterval int32  `json:"rotation_time_interval"`
	RotationTimeUnit     string `json:"rotation_time_unit"`
	DpName               string `json:"dp_name,omitempty"`
	CustEnv              string `json:"cust_env,omitempty"`
	CustCloudProvider    string `json:"cust_cloud_provider,omitempty"`
	CustAIAgentFramework string `json:"cust_ai_agent_framework,omitempty"`
}

// RegenerateKeyRequest is the request to regenerate an API key.
type RegenerateKeyRequest struct {
	UpdatedBy            string `json:"updated_by,omitempty"`
	RotationTimeInterval int32  `json:"rotation_time_interval"`
	RotationTimeUnit     string `json:"rotation_time_unit"`
}

// ApiKeyDeleteResponse is the response from deleting an API key.
type ApiKeyDeleteResponse struct {
	Message string `json:"message,omitempty"`
}

// CustomerApp represents a customer application.
type CustomerApp struct {
	CustomerAppID    string         `json:"customer_appId,omitempty"`
	AppName          string         `json:"app_name,omitempty"`
	TsgID            string         `json:"tsg_id,omitempty"`
	ModelName        string         `json:"model_name,omitempty"`
	CloudProvider    string         `json:"cloud_provider,omitempty"`
	Environment      string         `json:"environment,omitempty"`
	Status           string         `json:"status,omitempty"`
	CreatedBy        string         `json:"created_by,omitempty"`
	UpdatedBy        string         `json:"updated_by,omitempty"`
	AgentApp         bool           `json:"agent_app"`
	AiAgentFramework string         `json:"ai_agent_framework,omitempty"`
	AiSecProfileName string         `json:"ai_sec_profile_name,omitempty"`
	ApiKeysDPInfo    []APIKeyDPInfo `json:"api_keys_dp_info,omitempty"`
}

// CustomerAppListResponse is the list response for customer apps.
type CustomerAppListResponse struct {
	Items      []CustomerApp `json:"customer_apps"`
	NextOffset int           `json:"next_offset,omitempty"`
}

// UpdateAppRequest is the request to update a customer app.
type UpdateAppRequest struct {
	// AuthCode selects the deployment profile. The live service requires it.
	// When omitted, Update resolves an unambiguous code from the existing app.
	AuthCode         string `json:"auth_code,omitempty"`
	AppName          string `json:"app_name,omitempty"`
	ModelName        string `json:"model_name,omitempty"`
	CloudProvider    string `json:"cloud_provider,omitempty"`
	Environment      string `json:"environment,omitempty"`
	CustomerAppID    string `json:"customer_appId,omitempty"`
	TsgID            string `json:"tsg_id,omitempty"`
	Status           string `json:"status,omitempty"`
	CreatedBy        string `json:"created_by,omitempty"`
	UpdatedBy        string `json:"updated_by,omitempty"`
	AiAgentFramework string `json:"ai_agent_framework,omitempty"`
}

// DeleteAppResponse is the response from deleting a customer app.
type DeleteAppResponse struct {
	Message string `json:"message,omitempty"`
	CustomerApp
}

// DlpProfile represents a DLP data profile.
type DlpProfile struct {
	ID           string         `json:"id,omitempty"`
	Name         string         `json:"name,omitempty"`
	Description  string         `json:"description,omitempty"`
	FileBased    string         `json:"file-based,omitempty"`
	NonFileBased string         `json:"non-file-based,omitempty"`
	LogSeverity  string         `json:"log-severity,omitempty"`
	Rule1        map[string]any `json:"rule1,omitempty"`
	Rule2        map[string]any `json:"rule2,omitempty"`
	UUID         string         `json:"uuid,omitempty"`
	Version      string         `json:"version,omitempty"`
}

// DlpProfileListResponse is the list response for DLP profiles.
type DlpProfileListResponse struct {
	Items []DlpProfile `json:"dlp_profiles"`
}

// DeploymentProfile represents a deployment profile.
type DeploymentProfile struct {
	AuthCode       string `json:"auth_code,omitempty"`
	DpName         string `json:"dp_name,omitempty"`
	TsgID          string `json:"tsg_id,omitempty"`
	Status         string `json:"status,omitempty"`
	ExpirationDate string `json:"expiration_date,omitempty"`
	AveTextRecords int32  `json:"ave_text_records,omitempty"`
}

// DeploymentProfileListResponse is the list response for deployment profiles.
type DeploymentProfileListResponse struct {
	Items  []DeploymentProfile `json:"deployment_profiles"`
	Status string              `json:"status,omitempty"`
}

// ScanLog represents a scan activity log entry with all spec-defined fields.
type ScanLog struct {
	CspID                 string        `json:"csp_id,omitempty"`
	TsgID                 string        `json:"tsg_id,omitempty"`
	ScanID                string        `json:"scan_id,omitempty"`
	ScanSubReqID          int32         `json:"scan_sub_req_id,omitempty"`
	TransactionID         string        `json:"transaction_id,omitempty"`
	ApiKeyName            string        `json:"api_key_name,omitempty"`
	ProfileID             string        `json:"profile_id,omitempty"`
	ProfileName           string        `json:"profile_name,omitempty"`
	AppName               string        `json:"app_name,omitempty"`
	ModelName             string        `json:"model_name,omitempty"`
	User                  string        `json:"user,omitempty"`
	Environment           string        `json:"environment,omitempty"`
	CloudProvider         string        `json:"cloud_provider,omitempty"`
	AgentFramework        string        `json:"agent_framework,omitempty"`
	Tokens                int32         `json:"tokens,omitempty"`
	TextRecords           int32         `json:"text_records,omitempty"`
	ReportID              string        `json:"report_id,omitempty"`
	ReceivedTS            string        `json:"received_ts,omitempty"`
	CompletedTS           string        `json:"completed_ts,omitempty"`
	Status                string        `json:"status,omitempty"`
	Verdict               string        `json:"verdict,omitempty"`
	Action                ProfileAction `json:"action,omitempty"`
	IsPrompt              bool          `json:"is_prompt"`
	IsResponse            bool          `json:"is_response"`
	PIFinalVerdict        string        `json:"pi_final_verdict,omitempty"`
	UFFinalVerdict        string        `json:"uf_final_verdict,omitempty"`
	DLPFinalVerdict       string        `json:"dlp_final_verdict,omitempty"`
	DBSFinalVerdict       string        `json:"dbs_final_verdict,omitempty"`
	TCFinalVerdict        string        `json:"tc_final_verdict,omitempty"`
	MCFinalVerdict        string        `json:"mc_final_verdict,omitempty"`
	AgentFinalVerdict     string        `json:"agent_final_verdict,omitempty"`
	CGFinalVerdict        string        `json:"cg_final_verdict,omitempty"`
	TGFinalVerdict        string        `json:"tg_final_verdict,omitempty"`
	PromptPIVerdict       string        `json:"prompt_pi_verdict,omitempty"`
	PromptUFVerdict       string        `json:"prompt_uf_verdict,omitempty"`
	PromptDLPVerdict      string        `json:"prompt_dlp_verdict,omitempty"`
	PromptTCVerdict       string        `json:"prompt_tc_verdict,omitempty"`
	PromptMCVerdict       string        `json:"prompt_mc_verdict,omitempty"`
	PromptAgentVerdict    string        `json:"prompt_agent_verdict,omitempty"`
	PromptTGVerdict       string        `json:"prompt_tg_verdict,omitempty"`
	PromptVerdict         string        `json:"prompt_verdict,omitempty"`
	PromptPIAction        ProfileAction `json:"prompt_pi_action,omitempty"`
	PromptUFAction        ProfileAction `json:"prompt_uf_action,omitempty"`
	PromptDLPAction       ProfileAction `json:"prompt_dlp_action,omitempty"`
	PromptTCAction        ProfileAction `json:"prompt_tc_action,omitempty"`
	PromptMCAction        ProfileAction `json:"prompt_mc_action,omitempty"`
	PromptAgentAction     ProfileAction `json:"prompt_agent_action,omitempty"`
	PromptTGAction        ProfileAction `json:"prompt_tg_action,omitempty"`
	ResponseUFVerdict     string        `json:"response_uf_verdict,omitempty"`
	ResponseDLPVerdict    string        `json:"response_dlp_verdict,omitempty"`
	ResponseDBSVerdict    string        `json:"response_dbs_verdict,omitempty"`
	ResponseTCVerdict     string        `json:"response_tc_verdict,omitempty"`
	ResponseMCVerdict     string        `json:"response_mc_verdict,omitempty"`
	ResponseAgentVerdict  string        `json:"response_agent_verdict,omitempty"`
	ResponseCGVerdict     string        `json:"response_cg_verdict,omitempty"`
	ResponseTGVerdict     string        `json:"response_tg_verdict,omitempty"`
	ResponseUFAction      ProfileAction `json:"response_uf_action,omitempty"`
	ResponseDLPAction     ProfileAction `json:"response_dlp_action,omitempty"`
	ResponseDBSAction     ProfileAction `json:"response_dbs_action,omitempty"`
	ResponseTCAction      ProfileAction `json:"response_tc_action,omitempty"`
	ResponseMCAction      ProfileAction `json:"response_mc_action,omitempty"`
	ResponseAgentAction   ProfileAction `json:"response_agent_action,omitempty"`
	ResponseCGAction      ProfileAction `json:"response_cg_action,omitempty"`
	ResponseTGAction      ProfileAction `json:"response_tg_action,omitempty"`
	ResponseVerdict       string        `json:"response_verdict,omitempty"`
	DetectionServiceFlags int32         `json:"detection_service_flags,omitempty"`
	ContentMasked         bool          `json:"content_masked"`
	UserIP                string        `json:"user_ip,omitempty"`
}

// ScanLogListOpts are options for listing scan logs (spec: POST /v1/mgmt/scanlogs).
type ScanLogListOpts struct {
	TimeInterval int64  // required: time_interval query param
	TimeUnit     string // required: time_unit query param (hour, day, etc.)
	PageNumber   int32  // required: pageNumber query param
	PageSize     int32  // required: pageSize query param
	Filter       string // required: filter query param (all|benign|threat)
	PageToken    string // optional: sent in request body as PageTokenJsonObject
}

// PageTokenRequest is the request body for paginated scan log queries.
type PageTokenRequest struct {
	PageToken string `json:"page_token,omitempty"`
}

// ScanResultForDashboard contains dashboard-level scan result summary.
type ScanResultForDashboard struct {
	TextRecordsCount       int32     `json:"text_records_count,omitempty"`
	APICallsCount          int32     `json:"api_calls_count,omitempty"`
	ThreatsCount           int32     `json:"threats_count,omitempty"`
	AllTransactionsCount   int32     `json:"all_transactions_count,omitempty"`
	BenignTransactionCount int32     `json:"benign_transaction_count,omitempty"`
	ScanResultEntries      []ScanLog `json:"scan_result_entries,omitempty"`
}

// ScanLogListResponse is the list response for scan logs matching PaginatedScanResultsObject.
type ScanLogListResponse struct {
	ScanResultForDashboard *ScanResultForDashboard `json:"scan_result_for_dashboard,omitempty"`
	TotalPages             int32                   `json:"total_pages,omitempty"`
	PageNumber             int32                   `json:"page_number,omitempty"`
	PageSize               int32                   `json:"page_size,omitempty"`
	PageToken              string                  `json:"page_token,omitempty"`
	Revision               int32                   `json:"revision,omitempty"`
}

// OAuthTokenRequest is the request body for getting an OAuth token via the management API.
type OAuthTokenRequest struct {
	ClientID    string `json:"client_id"`
	CustomerApp string `json:"customer_app,omitempty"`
}

// OAuthToken represents an OAuth token from the management API.
type OAuthToken struct {
	AccessToken string `json:"access_token,omitempty"`
	TokenType   string `json:"token_type,omitempty"`
	ExpiresIn   string `json:"expires_in,omitempty"`
	IssuedAt    string `json:"issued_at,omitempty"`
	ClientID    string `json:"client_id,omitempty"`
	Status      string `json:"status,omitempty"`
}

// String formats OAuthToken with AccessToken redacted.
func (t OAuthToken) String() string {
	return fmt.Sprintf("runtime.OAuthToken{ClientID:%q, TokenType:%q, ExpiresIn:%q, Status:%q, AccessToken:%q}",
		t.ClientID, t.TokenType, t.ExpiresIn, t.Status, internal.RedactSecret(t.AccessToken))
}

// GoString implements fmt.GoStringer with AccessToken redacted.
func (t OAuthToken) GoString() string { return t.String() }

// DeleteConflictResponse is the 409 conflict response when deleting a profile/topic in use.
type DeleteConflictResponse struct {
	Message string            `json:"message,omitempty"`
	Payload []SecurityProfile `json:"payload,omitempty"`
}

// APIKeyDPInfo holds API key + deployment profile info within a customer app.
type APIKeyDPInfo struct {
	ApiKeyName string `json:"api_key_name"`
	DpName     string `json:"dp_name"`
	AuthCode   string `json:"auth_code"`
}

// String formats APIKeyDPInfo with AuthCode redacted.
func (i APIKeyDPInfo) String() string {
	return fmt.Sprintf("runtime.APIKeyDPInfo{ApiKeyName:%q, DpName:%q, AuthCode:%q}",
		i.ApiKeyName, i.DpName, internal.RedactSecret(i.AuthCode))
}

// GoString implements fmt.GoStringer with AuthCode redacted.
func (i APIKeyDPInfo) GoString() string { return i.String() }

// InvalidateTokenResponse is the response from invalidating a token.
type InvalidateTokenResponse struct {
	Message string `json:"message,omitempty"`
}

// SeverityByConfidence holds optional, open-ended toxicity severity overrides.
type SeverityByConfidence struct {
	ProfileJSON `json:"-"`
	High        string `json:"high,omitempty"`
	Moderate    string `json:"moderate,omitempty"`
}

// SourceCodeDetectionConfig holds observed source-code detection settings.
type SourceCodeDetectionConfig struct {
	ProfileJSON `json:"-"`
	Action      ProfileAction `json:"action,omitempty"`
	Severity    string        `json:"severity,omitempty"`
}

// ProtectionConfiguration contains the four protection families for one direction.
// ModelConfiguration retains its own direct fields for legacy keyed literals.
type ProtectionConfiguration struct {
	ProfileJSON     `json:"-"`
	DataProtection  *DataProtectionConfig   `json:"data-protection,omitempty"`
	AppProtection   *AppProtectionConfig    `json:"app-protection,omitempty"`
	ModelProtection []ModelProtectionConfig `json:"model-protection,omitempty"`
	AgentProtection []AgentProtectionConfig `json:"agent-protection,omitempty"`
}

// ContentTypeConfigurations holds independent directional protections.
// Extensions on ProfileJSON preserve future direction keys without conversion.
type ContentTypeConfigurations struct {
	ProfileJSON  `json:"-"`
	Prompt       *ProtectionConfiguration `json:"prompt,omitempty"`
	Response     *ProtectionConfiguration `json:"response,omitempty"`
	ToolCall     *ProtectionConfiguration `json:"tool-call,omitempty"`
	ToolResponse *ProtectionConfiguration `json:"tool-response,omitempty"`
}
