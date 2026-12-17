package modelsecurity

import (
	"context"
	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/internal"
	"github.com/cdot65/prisma-airs-go/aisec/modelsecurity/schema"
)

// ListAll collects offset pages with caller-selected bounds and the server total.
// When the server reports CountCapped=true, the capped total_items count is ignored
// so pagination continues until a short or empty page is observed.
func (c *ScansClient) ListAll(ctx context.Context, opts ScanListOpts, bounds aisec.CollectOptions) ([]ScanBaseResponse, error) {
	capped := false
	return internal.CollectPages(ctx, bounds, func(ctx context.Context, offset, limit int) (aisec.ListPage[ScanBaseResponse], error) {
		opts.Limit = limit
		opts.Skip = offset
		response, err := c.List(ctx, opts)
		if err != nil {
			return aisec.ListPage[ScanBaseResponse]{}, err
		}
		if response.CountCapped != nil && *response.CountCapped {
			capped = true
		}
		total := response.Metadata.TotalItems
		if capped {
			total = nil
		}
		return aisec.ListPage[ScanBaseResponse]{Items: response.Items, Total: total}, nil
	})
}

// ListAll collects offset pages with caller-selected bounds and the server total.
func (c *SecurityGroupsClient) ListAll(ctx context.Context, opts GroupListOpts, bounds aisec.CollectOptions) ([]ModelSecurityGroupResponse, error) {
	return internal.CollectPages(ctx, bounds, func(ctx context.Context, offset, limit int) (aisec.ListPage[ModelSecurityGroupResponse], error) {
		opts.Limit = limit
		opts.Skip = offset
		response, err := c.List(ctx, opts)
		if err != nil {
			return aisec.ListPage[ModelSecurityGroupResponse]{}, err
		}
		return aisec.ListPage[ModelSecurityGroupResponse]{Items: response.Items, Total: response.Metadata.TotalItems}, nil
	})
}

// ListAll collects offset pages with caller-selected bounds and the server total.
func (c *SecurityRulesClient) ListAll(ctx context.Context, opts RuleListOpts, bounds aisec.CollectOptions) ([]ModelSecurityRuleResponse, error) {
	return internal.CollectPages(ctx, bounds, func(ctx context.Context, offset, limit int) (aisec.ListPage[ModelSecurityRuleResponse], error) {
		opts.Limit = limit
		opts.Skip = offset
		response, err := c.List(ctx, opts)
		if err != nil {
			return aisec.ListPage[ModelSecurityRuleResponse]{}, err
		}
		return aisec.ListPage[ModelSecurityRuleResponse]{Items: response.Items, Total: response.Metadata.TotalItems}, nil
	})
}

// ListAll collects offset pages with caller-selected bounds and the server total.
func (c *ModelsClient) ListAll(ctx context.Context, opts ModelListOpts, bounds aisec.CollectOptions) ([]schema.ModelResponse, error) {
	return internal.CollectPages(ctx, bounds, func(ctx context.Context, offset, limit int) (aisec.ListPage[schema.ModelResponse], error) {
		opts.Limit = limit
		opts.Skip = offset
		response, err := c.List(ctx, opts)
		if err != nil {
			return aisec.ListPage[schema.ModelResponse]{}, err
		}
		return aisec.ListPage[schema.ModelResponse]{Items: response.Models, Total: toInt(response.Pagination.TotalItems)}, nil
	})
}

// ListAllVersions collects offset pages with caller-selected bounds and the server total.
func (c *ModelsClient) ListAllVersions(ctx context.Context, id string, opts ModelVersionListOpts, bounds aisec.CollectOptions) ([]schema.ModelVersionResponse, error) {
	return internal.CollectPages(ctx, bounds, func(ctx context.Context, offset, limit int) (aisec.ListPage[schema.ModelVersionResponse], error) {
		opts.Limit = limit
		opts.Skip = offset
		response, err := c.ListVersions(ctx, id, opts)
		if err != nil {
			return aisec.ListPage[schema.ModelVersionResponse]{}, err
		}
		return aisec.ListPage[schema.ModelVersionResponse]{Items: response.ModelVersions, Total: toInt(response.Pagination.TotalItems)}, nil
	})
}

// ListAllFiles collects offset pages with caller-selected bounds and the server total.
func (c *ModelVersionsClient) ListAllFiles(ctx context.Context, id string, opts PageOpts, bounds aisec.CollectOptions) ([]schema.FileResponse, error) {
	return internal.CollectPages(ctx, bounds, func(ctx context.Context, offset, limit int) (aisec.ListPage[schema.FileResponse], error) {
		opts.Limit = limit
		opts.Skip = offset
		response, err := c.ListFiles(ctx, id, opts)
		if err != nil {
			return aisec.ListPage[schema.FileResponse]{}, err
		}
		return aisec.ListPage[schema.FileResponse]{Items: response.Files, Total: toInt(response.Pagination.TotalItems)}, nil
	})
}

// ListAll collects offset pages with caller-selected bounds and the server total.
func (c *CustomRulesClient) ListAll(ctx context.Context, opts CustomRuleListOpts, bounds aisec.CollectOptions) ([]schema.CustomRuleListItem, error) {
	return internal.CollectPages(ctx, bounds, func(ctx context.Context, offset, limit int) (aisec.ListPage[schema.CustomRuleListItem], error) {
		opts.Limit = limit
		opts.Skip = offset
		response, err := c.List(ctx, opts)
		if err != nil {
			return aisec.ListPage[schema.CustomRuleListItem]{}, err
		}
		return aisec.ListPage[schema.CustomRuleListItem]{Items: response.CustomRules, Total: toInt(response.Pagination.TotalItems)}, nil
	})
}
func toInt(value aisec.Optional[int64]) *int {
	raw, ok := value.Get()
	if !ok {
		return nil
	}
	result := int(raw)
	return &result
}

// ListAllVersions walks custom-rule snapshot versions using opaque cursors, never item offsets.
func (c *CustomRulesClient) ListAllVersions(ctx context.Context, opts SnapshotListOpts, bounds aisec.CollectOptions) ([]schema.SnapshotVersion, error) {
	limit := bounds.Limit
	if limit == 0 {
		limit = 50
	}
	maximum := 10000
	if bounds.Max != nil {
		maximum = *bounds.Max
	}
	if limit < 1 || maximum < 0 {
		return nil, aisec.NewAISecSDKError("invalid snapshot listing bounds", aisec.UserRequestPayloadError)
	}
	items := []schema.SnapshotVersion{}
	seen := map[string]bool{}
	opts.Limit = limit
	for page := 0; page < 10000; page++ {
		if seen[opts.NextToken] {
			return nil, aisec.NewAISecSDKError("snapshot listing returned a repeated cursor", aisec.AISecSDKInternalError)
		}
		seen[opts.NextToken] = true
		response, err := c.ListVersions(ctx, opts)
		if err != nil {
			return nil, err
		}
		count := len(response.Versions)
		if maximum > 0 && len(items)+count > maximum {
			count = maximum - len(items)
		}
		items = append(items, response.Versions[:count]...)
		if maximum > 0 && len(items) >= maximum {
			return items, nil
		}
		token, ok := response.Pagination.NextToken.Get()
		if !ok || token == "" {
			return items, nil
		}
		if len(response.Versions) == 0 {
			return nil, aisec.NewAISecSDKError("snapshot listing returned an empty non-final page", aisec.AISecSDKInternalError)
		}
		opts.NextToken = token
	}
	return nil, aisec.NewAISecSDKError("snapshot listing exceeded its page bound", aisec.AISecSDKInternalError)
}

// ListAll collects artifact scan offset pages with caller-selected bounds.
// When CountCapped is true on any page, reported total_items is ignored so
// pagination does not terminate early.
func (c *ArtifactScansClient) ListAll(ctx context.Context, opts ArtifactScanListOpts, bounds aisec.CollectOptions) ([]schema.ArtifactScanDetailResponse, error) {
	capped := false
	return internal.CollectPages(ctx, bounds, func(ctx context.Context, offset, limit int) (aisec.ListPage[schema.ArtifactScanDetailResponse], error) {
		opts.Limit = limit
		opts.Skip = offset
		response, err := c.List(ctx, opts)
		if err != nil {
			return aisec.ListPage[schema.ArtifactScanDetailResponse]{}, err
		}
		if response.CountCapped != nil && *response.CountCapped {
			capped = true
		}
		total := toInt(response.Pagination.TotalItems)
		if capped {
			total = nil
		}
		return aisec.ListPage[schema.ArtifactScanDetailResponse]{Items: response.Scans, Total: total}, nil
	})
}

// ListAll collects supply chain artifact offset pages with caller-selected bounds.
// When CountCapped is true on any page, reported total_items is ignored.
func (c *ArtifactsClient) ListAll(ctx context.Context, opts ArtifactListOpts, bounds aisec.CollectOptions) ([]schema.ArtifactResponse, error) {
	capped := false
	return internal.CollectPages(ctx, bounds, func(ctx context.Context, offset, limit int) (aisec.ListPage[schema.ArtifactResponse], error) {
		opts.Limit = limit
		opts.Skip = offset
		response, err := c.List(ctx, opts)
		if err != nil {
			return aisec.ListPage[schema.ArtifactResponse]{}, err
		}
		if response.CountCapped != nil && *response.CountCapped {
			capped = true
		}
		total := toInt(response.Pagination.TotalItems)
		if capped {
			total = nil
		}
		return aisec.ListPage[schema.ArtifactResponse]{Items: response.Artifacts, Total: total}, nil
	})
}

// ListAll collects supply chain security group offset pages with caller-selected bounds.
func (c *SupplyChainGroupsClient) ListAll(ctx context.Context, opts SupplyChainGroupListOpts, bounds aisec.CollectOptions) ([]schema.SupplyChainSecurityGroupListItem, error) {
	return internal.CollectPages(ctx, bounds, func(ctx context.Context, offset, limit int) (aisec.ListPage[schema.SupplyChainSecurityGroupListItem], error) {
		opts.Limit = limit
		opts.Skip = offset
		response, err := c.List(ctx, opts)
		if err != nil {
			return aisec.ListPage[schema.SupplyChainSecurityGroupListItem]{}, err
		}
		return aisec.ListPage[schema.SupplyChainSecurityGroupListItem]{Items: response.SupplyChainSecurityGroups, Total: toInt(response.Pagination.TotalItems)}, nil
	})
}

// ListAllRuleInstances collects rule instance offset pages for one supply chain security group.
func (c *SupplyChainGroupsClient) ListAllRuleInstances(ctx context.Context, scsgUUID string, opts SupplyChainRuleInstanceListOpts, bounds aisec.CollectOptions) ([]schema.ScsgRuleInstanceResponse, error) {
	return internal.CollectPages(ctx, bounds, func(ctx context.Context, offset, limit int) (aisec.ListPage[schema.ScsgRuleInstanceResponse], error) {
		opts.Limit = limit
		opts.Skip = offset
		response, err := c.ListRuleInstances(ctx, scsgUUID, opts)
		if err != nil {
			return aisec.ListPage[schema.ScsgRuleInstanceResponse]{}, err
		}
		return aisec.ListPage[schema.ScsgRuleInstanceResponse]{Items: response.RuleInstances, Total: toInt(response.Pagination.TotalItems)}, nil
	})
}

// ListAll collects artifact override offset pages with caller-selected bounds.
func (c *ArtifactOverridesClient) ListAll(ctx context.Context, opts ArtifactOverrideListOpts, bounds aisec.CollectOptions) ([]schema.ArtifactOverrideResponse, error) {
	return internal.CollectPages(ctx, bounds, func(ctx context.Context, offset, limit int) (aisec.ListPage[schema.ArtifactOverrideResponse], error) {
		opts.Limit = limit
		opts.Skip = offset
		response, err := c.List(ctx, opts)
		if err != nil {
			return aisec.ListPage[schema.ArtifactOverrideResponse]{}, err
		}
		return aisec.ListPage[schema.ArtifactOverrideResponse]{Items: response.ArtifactOverrides, Total: toInt(response.Pagination.TotalItems)}, nil
	})
}
