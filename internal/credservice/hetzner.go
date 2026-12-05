package credservice

import (
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
)

// hetznerGrantScope preserves the intersection with a scoped write permission
// approved in the same batch. If that write grant expires first, the dangerous
// grant must not acquire permissions outside the scope the batch conferred.
func hetznerGrantScope(pair grants.Pair, batch []pairWithSpec) []grants.Pair {
	var write string
	switch pair.Permission {
	case hetznerpolicy.PermHCloudDangerous:
		write = hetznerpolicy.PermHCloudWrite
	case hetznerpolicy.PermHetznerStorageDangerous:
		write = hetznerpolicy.PermHetznerStorageWrite
	default:
		return nil
	}
	var restricted []grants.Pair
	scopedWrite := false
	for _, item := range batch {
		target := item.pair.Target
		if item.pair.Permission != write || target.Project != pair.Target.Project {
			continue
		}
		if !target.HasLabel {
			return nil
		}
		scopedWrite = true
		if !pair.Target.HasLabel || (pair.Target.LabelKey == target.LabelKey && pair.Target.LabelValue == target.LabelValue) {
			restricted = append(restricted, grants.Pair{Permission: pair.Permission, Target: target})
		}
	}
	if scopedWrite && restricted == nil {
		return []grants.Pair{}
	}
	return restricted
}

func (g *grantState) projectPairs() []grants.Pair {
	if g.hetznerScope != nil {
		return g.hetznerScope
	}
	return g.pairs
}
