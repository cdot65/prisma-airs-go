package runtime

import (
	"context"

	"github.com/cdot65/prisma-airs-go/aisec/dlp"
	parity "github.com/cdot65/prisma-airs-go/aisec/parity/schema"
)

// DictionaryUpload contains typed metadata and the keyword file bytes; no JSON-string input is needed.
type DictionaryUpload = dlp.DictionaryUpload

// DictionaryGetOptions controls whether keyword content is included.
type DictionaryGetOptions = dlp.DictionaryGetOptions

// Create uploads metadata.json and a keyword file through the shared management OAuth pipeline.
func (c *DictionariesClient) Create(ctx context.Context, input DictionaryUpload) (*parity.DictionaryResponse, error) {
	return c.inner.Create(ctx, input)
}

// Replace replaces the dictionary; a valid 204 returns nil, nil, rather than inventing a record.
func (c *DictionariesClient) Replace(ctx context.Context, id string, input DictionaryUpload) (*parity.DictionaryResponse, error) {
	return c.inner.Replace(ctx, id, input)
}

// Get reads a dictionary, optionally with its keyword content.
func (c *DictionariesClient) Get(ctx context.Context, id string, opts DictionaryGetOptions) (*parity.DictionaryResponse, error) {
	return c.inner.Get(ctx, id, opts)
}
