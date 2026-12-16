package hcloudproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// upstreamClient abstracts Baxter-authenticated pre-flight GET and list
// operations needed by policy enforcement.
type upstreamClient interface {
	GetResource(ctx context.Context, collectionPath, id, wrapperKey string) (map[string]any, error)
	ListResources(ctx context.Context, collectionPath, listKey string, query url.Values) ([]map[string]any, error)
}

type resourceMeta struct {
	collectionPath string
	listKey        string
	wrapperKey     string
}

var cloudResourceMeta = map[string]resourceMeta{
	"server":          {collectionPath: "/servers", listKey: "servers", wrapperKey: "server"},
	"volume":          {collectionPath: "/volumes", listKey: "volumes", wrapperKey: "volume"},
	"network":         {collectionPath: "/networks", listKey: "networks", wrapperKey: "network"},
	"firewall":        {collectionPath: "/firewalls", listKey: "firewalls", wrapperKey: "firewall"},
	"primary_ip":      {collectionPath: "/primary_ips", listKey: "primary_ips", wrapperKey: "primary_ip"},
	"floating_ip":     {collectionPath: "/floating_ips", listKey: "floating_ips", wrapperKey: "floating_ip"},
	"placement_group": {collectionPath: "/placement_groups", listKey: "placement_groups", wrapperKey: "placement_group"},
	"certificate":     {collectionPath: "/certificates", listKey: "certificates", wrapperKey: "certificate"},
	"image":           {collectionPath: "/images", listKey: "images", wrapperKey: "image"},
	"ssh_key":         {collectionPath: "/ssh_keys", listKey: "ssh_keys", wrapperKey: "ssh_key"},
	"load_balancer":   {collectionPath: "/load_balancers", listKey: "load_balancers", wrapperKey: "load_balancer"},
}

// scopeResolver resolves and verifies resource ownership within a single
// request, deduplicating IDs and using paginated label_selector / name list
// endpoints so upstream call counts stay proportional to in-scope resources
// rather than unbounded per-ID fan-out.
type scopeResolver struct {
	client upstreamClient

	singleCache          map[string]map[string]map[string]any // collectionPath -> idStr -> obj
	scopedListLoaded     map[string]bool                      // collectionPath -> loaded for granted
	scopedByID           map[string]map[int64]map[string]any  // collectionPath -> id -> obj
	scopedByName         map[string]map[string]map[string]any // collectionPath -> name -> obj
	imagesByName         map[string][]map[string]any          // name -> images
	sshKeysByName        map[string][]map[string]any          // name -> ssh keys
	zoneNames            []string                             // canonical names of every zone in the project
	zoneNamesLoaded      bool
	onZoneResolved       func(string)
	onManagedCertDomains func([]string)
	onProjectZones       func([]string)
}

func newScopeResolver(client upstreamClient) *scopeResolver {
	return &scopeResolver{
		client:           client,
		singleCache:      make(map[string]map[string]map[string]any),
		scopedListLoaded: make(map[string]bool),
		scopedByID:       make(map[string]map[int64]map[string]any),
		scopedByName:     make(map[string]map[string]map[string]any),
		imagesByName:     make(map[string][]map[string]any),
		sshKeysByName:    make(map[string][]map[string]any),
	}
}

func (r *scopeResolver) getSingle(ctx context.Context, collectionPath, id, wrapperKey string) (map[string]any, error) {
	if byID := r.singleCache[collectionPath]; byID != nil {
		if obj, ok := byID[id]; ok {
			return obj, nil
		}
	}
	if numID, err := strconv.ParseInt(id, 10, 64); err == nil {
		if byID := r.scopedByID[collectionPath]; byID != nil {
			if obj, ok := byID[numID]; ok {
				return obj, nil
			}
		}
	}
	obj, err := r.client.GetResource(ctx, collectionPath, id, wrapperKey)
	if err != nil {
		return nil, err
	}
	// Bind the evidence to the requested object: a numeric lookup must
	// return that ID.
	if isPositiveInt64(id) {
		got, ok, err := extractOptionalPositiveInt(obj, "id")
		if err != nil || !ok || strconv.FormatInt(got, 10) != id {
			return nil, errUpstreamFailed
		}
	}
	if r.singleCache[collectionPath] == nil {
		r.singleCache[collectionPath] = make(map[string]map[string]any)
	}
	r.singleCache[collectionPath][id] = obj
	return obj, nil
}

func (r *scopeResolver) fetchAndVerifyLabels(
	ctx context.Context,
	collectionPath, id, wrapperKey string,
	granted []LabelRequirement,
) (map[string]any, map[string]string, *policyError) {
	obj, err := r.getSingle(ctx, collectionPath, id, wrapperKey)
	if err != nil {
		return nil, nil, mapUpstreamFetchError(err, auditlog.DenialResourceNotInScope, "target resource not found or outside grant scope")
	}
	labels, err := extractLabelsMap(obj["labels"])
	if err != nil {
		return nil, nil, &policyError{
			status:  http.StatusBadGateway,
			reason:  auditlog.DenialPreflightInvalidLabels,
			message: "upstream resource returned invalid labels",
		}
	}
	if !labelsMatchGranted(labels, granted) {
		return nil, nil, &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialLabelMismatch,
			message: "resource does not carry required grant label",
		}
	}
	return obj, labels, nil
}

func (r *scopeResolver) loadScopedList(
	ctx context.Context,
	meta resourceMeta,
	granted []LabelRequirement,
) *policyError {
	if r.scopedListLoaded[meta.collectionPath] {
		return nil
	}
	byID := make(map[int64]map[string]any)
	byName := make(map[string]map[string]any)

	// Deduplicate granted label selectors so each distinct label requirement
	// triggers at most one paginated list sweep.
	seenSel := make(map[string]struct{}, len(granted))
	for _, req := range granted {
		sel := req.Key + "==" + req.Value
		if _, dup := seenSel[sel]; dup {
			continue
		}
		seenSel[sel] = struct{}{}

		q := url.Values{}
		q.Set("label_selector", sel)
		items, err := r.client.ListResources(ctx, meta.collectionPath, meta.listKey, q)
		if err != nil {
			return mapUpstreamFetchError(err, auditlog.DenialCrossResourceDenied, "failed to resolve in-scope "+meta.listKey)
		}
		for _, item := range items {
			labels, err := extractLabelsMap(item["labels"])
			if err != nil {
				return &policyError{
					status:  http.StatusBadGateway,
					reason:  auditlog.DenialPreflightInvalidLabels,
					message: "upstream list returned invalid labels",
				}
			}
			// Always re-verify labels locally rather than blindly trusting upstream filtering.
			if !labelsMatchGranted(labels, granted) {
				continue
			}
			id, ok, err := extractOptionalPositiveInt(item, "id")
			if err != nil || !ok {
				continue
			}
			byID[id] = item
			if name, ok, err := extractOptionalString(item, "name"); err == nil && ok && name != "" {
				byName[name] = item
			}
		}
	}

	r.scopedByID[meta.collectionPath] = byID
	r.scopedByName[meta.collectionPath] = byName
	r.scopedListLoaded[meta.collectionPath] = true
	return nil
}

// verifyIDsInScope verifies that every ID in ids (deduplicated) belongs to a
// resource of resType carrying one of granted's ownership labels. It returns
// the verified resource objects keyed by ID.
//
// For a single unresolved ID it issues one cached GET; for multiple distinct
// IDs it issues a paginated list filtered by label_selector so the upstream
// request count never scales with arbitrary client-supplied ID lists.
func (r *scopeResolver) verifyIDsInScope(
	ctx context.Context,
	resType string,
	ids []int64,
	granted []LabelRequirement,
) (map[int64]map[string]any, *policyError) {
	if len(ids) == 0 {
		return nil, nil
	}
	meta, ok := cloudResourceMeta[resType]
	if !ok {
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialCrossResourceDenied,
			refused: true,
			message: fmt.Sprintf("unsupported cross-resource type %q", resType),
		}
	}

	// Deduplicate deterministically.
	uniqueMap := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		uniqueMap[id] = struct{}{}
	}
	unique := make([]int64, 0, len(uniqueMap))
	for id := range uniqueMap {
		unique = append(unique, id)
	}
	sort.Slice(unique, func(i, j int) bool { return unique[i] < unique[j] })

	verified := make(map[int64]map[string]any, len(unique))
	var unresolved []int64

	for _, id := range unique {
		if r.scopedListLoaded[meta.collectionPath] {
			obj, found := r.scopedByID[meta.collectionPath][id]
			if !found {
				return nil, &policyError{
					status:     http.StatusForbidden,
					reason:     auditlog.DenialCrossResourceDenied,
					resourceID: strconv.FormatInt(id, 10),
					message:    fmt.Sprintf("referenced %s %d is outside grant scope", meta.wrapperKey, id),
				}
			}
			verified[id] = obj
			continue
		}
		if byID := r.singleCache[meta.collectionPath]; byID != nil {
			if obj, found := byID[strconv.FormatInt(id, 10)]; found {
				labels, err := extractLabelsMap(obj["labels"])
				if err != nil {
					return nil, &policyError{
						status:  http.StatusBadGateway,
						reason:  auditlog.DenialPreflightInvalidLabels,
						message: "upstream resource returned invalid labels",
					}
				}
				if !labelsMatchGranted(labels, granted) {
					return nil, &policyError{
						status:  http.StatusForbidden,
						reason:  auditlog.DenialCrossResourceDenied,
						message: fmt.Sprintf("referenced %s %d is outside grant scope", meta.wrapperKey, id),
					}
				}
				verified[id] = obj
				continue
			}
		}
		unresolved = append(unresolved, id)
	}

	if len(unresolved) == 0 {
		return verified, nil
	}

	// Fast path for a single referenced resource: one cached GET.
	if len(unresolved) == 1 {
		id := unresolved[0]
		obj, _, pErr := r.fetchAndVerifyLabels(ctx, meta.collectionPath, strconv.FormatInt(id, 10), meta.wrapperKey, granted)
		if pErr != nil {
			if pErr.status == http.StatusForbidden {
				return nil, &policyError{
					status:     http.StatusForbidden,
					reason:     auditlog.DenialCrossResourceDenied,
					resourceID: strconv.FormatInt(id, 10),
					message:    fmt.Sprintf("referenced %s %d is outside grant scope", meta.wrapperKey, id),
				}
			}
			return nil, pErr
		}
		verified[id] = obj
		return verified, nil
	}

	// Multiple distinct IDs: resolve via paginated label_selector list.
	if pErr := r.loadScopedList(ctx, meta, granted); pErr != nil {
		return nil, pErr
	}
	byID := r.scopedByID[meta.collectionPath]
	for _, id := range unresolved {
		obj, found := byID[id]
		if !found {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialCrossResourceDenied,
				message: fmt.Sprintf("referenced %s %d is outside grant scope", meta.wrapperKey, id),
			}
		}
		verified[id] = obj
	}
	return verified, nil
}

// verifySSHKeysInScope verifies every referenced SSH key (by ID or name) is
// owned by the grant's label scope using a paginated label_selector list
// (or a single cached GET when only one ID is referenced).
func (r *scopeResolver) verifySSHKeysInScope(
	ctx context.Context,
	ids map[int64]struct{},
	names map[string]struct{},
	granted []LabelRequirement,
) *policyError {
	if len(ids) == 0 && len(names) == 0 {
		return nil
	}
	// Single ID, no names: use verifyIDsInScope fast path.
	if len(names) == 0 && len(ids) == 1 {
		for id := range ids {
			_, pErr := r.verifyIDsInScope(ctx, "ssh_key", []int64{id}, granted)
			return pErr
		}
	}
	meta := cloudResourceMeta["ssh_key"]
	if pErr := r.loadScopedList(ctx, meta, granted); pErr != nil {
		return pErr
	}
	byID := r.scopedByID[meta.collectionPath]
	byName := r.scopedByName[meta.collectionPath]
	for id := range ids {
		if _, ok := byID[id]; !ok {
			return &policyError{
				status:     http.StatusForbidden,
				reason:     auditlog.DenialCrossResourceDenied,
				resourceID: strconv.FormatInt(id, 10),
				message:    fmt.Sprintf("referenced ssh_key %d is outside grant scope", id),
			}
		}
	}
	for name := range names {
		if _, ok := byName[name]; !ok {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialCrossResourceDenied,
				message: fmt.Sprintf("referenced ssh_key %q is outside grant scope", name),
			}
		}
	}
	return nil
}

// serverHasBoundBackups reports whether any backup image is bound to the
// server. The list is filtered upstream and checked again locally.
func (r *scopeResolver) serverHasBoundBackups(ctx context.Context, serverID string) (bool, *policyError) {
	q := url.Values{}
	q.Set("type", "backup")
	q.Set("bound_to", serverID)
	items, err := r.client.ListResources(ctx, "/images", "images", q)
	if err != nil {
		return false, mapUpstreamFetchError(err, auditlog.DenialCrossResourceDenied, "failed to list the server's backups")
	}
	for _, img := range items {
		typ, _, err := extractOptionalString(img, "type")
		if err != nil {
			return false, invalidUpstreamResource("image", "type")
		}
		bound, has, err := extractOptionalPositiveInt(img, "bound_to")
		if err != nil {
			return false, invalidUpstreamResource("image", "bound_to")
		}
		if typ == "backup" && has && strconv.FormatInt(bound, 10) == serverID {
			return true, nil
		}
	}
	return false, nil
}

// sshKeyIDByName returns the ID of the SSH key called name. Names verified by
// verifySSHKeysInScope come from the scoped list; other names are looked up
// with GET /ssh_keys?name=, which must return exactly one exact match.
func (r *scopeResolver) sshKeyIDByName(ctx context.Context, name string) (int64, *policyError) {
	meta := cloudResourceMeta["ssh_key"]
	if obj, ok := r.scopedByName[meta.collectionPath][name]; ok {
		if id, ok, err := extractOptionalPositiveInt(obj, "id"); err == nil && ok {
			return id, nil
		}
	}
	keys, cached := r.sshKeysByName[name]
	if !cached {
		q := url.Values{}
		q.Set("name", name)
		var err error
		keys, err = r.client.ListResources(ctx, meta.collectionPath, meta.listKey, q)
		if err != nil {
			return 0, mapUpstreamFetchError(err, auditlog.DenialCrossResourceDenied, fmt.Sprintf("failed to resolve ssh_key %q", name))
		}
		r.sshKeysByName[name] = keys
	}
	var ids []int64
	for _, k := range keys {
		if n, ok, err := extractOptionalString(k, "name"); err == nil && ok && n == name {
			id, ok, err := extractOptionalPositiveInt(k, "id")
			if err != nil || !ok {
				return 0, invalidUpstreamResource("ssh_key", "id")
			}
			ids = append(ids, id)
		}
	}
	if len(ids) != 1 {
		return 0, &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialCrossResourceDenied,
			message: fmt.Sprintf("referenced ssh_key %q not found or ambiguous", name),
		}
	}
	return ids[0], nil
}

// pinSSHKeyRefs rewrites every ssh_keys array in the forwarded body so each
// entry is the numeric ID it was authorized as. A name or numeric string is
// never forwarded, so the provider cannot resolve it to a different key than
// the one checked (Astra 8).
func (r *scopeResolver) pinSSHKeyRefs(ctx context.Context, col *collectedRefs) *policyError {
	for _, list := range col.sshKeyLists {
		arr, ok := list.parent[list.key].([]any)
		if !ok {
			continue
		}
		pinned := make([]any, 0, len(arr))
		for _, item := range arr {
			switch tv := item.(type) {
			case json.Number:
				id, err := parsePositiveJSONInt64(tv)
				if err != nil {
					return badCrossResourceBody(err)
				}
				pinned = append(pinned, json.Number(strconv.FormatInt(id, 10)))
			case string:
				if isPositiveInt64(tv) {
					pinned = append(pinned, json.Number(tv))
					continue
				}
				id, pErr := r.sshKeyIDByName(ctx, tv)
				if pErr != nil {
					return pErr
				}
				pinned = append(pinned, json.Number(strconv.FormatInt(id, 10)))
			default:
				return badCrossResourceBody(errors.New("ssh_keys entry must be a positive integer or non-empty string"))
			}
		}
		list.parent[list.key] = pinned
	}
	return nil
}

// resolveImageRef returns every image a reference can select upstream: the
// image with that ID, or every image whose name matches exactly.
func (r *scopeResolver) resolveImageRef(ctx context.Context, ref imageRef) ([]map[string]any, *policyError) {
	if ref.isID {
		obj, err := r.getSingle(ctx, "/images", strconv.FormatInt(ref.id, 10), "image")
		if err != nil {
			return nil, mapUpstreamFetchError(err, auditlog.DenialCrossResourceDenied, fmt.Sprintf("referenced image %d not found or outside grant scope", ref.id))
		}
		return []map[string]any{obj}, nil
	}

	// Non-numeric image name: resolve via GET /images?name=<name> (paginated & cached).
	imgs, cached := r.imagesByName[ref.name]
	if !cached {
		q := url.Values{}
		q.Set("name", ref.name)
		var err error
		imgs, err = r.client.ListResources(ctx, "/images", "images", q)
		if err != nil {
			return nil, mapUpstreamFetchError(err, auditlog.DenialCrossResourceDenied, fmt.Sprintf("failed to resolve image %q", ref.name))
		}
		r.imagesByName[ref.name] = imgs
	}
	// Filter to exact name matches in case upstream/mock returns broader results.
	var matched []map[string]any
	for _, img := range imgs {
		if n, ok, err := extractOptionalString(img, "name"); err == nil && ok && n == ref.name {
			matched = append(matched, img)
		}
	}
	if len(matched) == 0 {
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialCrossResourceDenied,
			message: fmt.Sprintf("referenced image %q not found or outside grant scope", ref.name),
		}
	}
	return matched, nil
}

// imagesArePrivate classifies the images a reference resolved to. It fails
// for unknown image types and for a name that selects a private image among
// several matches, because the provider's choice would then be unknown.
func imagesArePrivate(ref imageRef, objs []map[string]any) (bool, *policyError) {
	anyPrivate := false
	for _, obj := range objs {
		private, pErr := imageIsPrivate(obj)
		if pErr != nil {
			return false, pErr
		}
		anyPrivate = anyPrivate || private
	}
	if anyPrivate && len(objs) != 1 {
		return true, &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialCrossResourceDenied,
			message: fmt.Sprintf("ambiguous private image name %q", ref.name),
		}
	}
	return anyPrivate, nil
}

// pinImageRef rewrites the image reference in the forwarded body to the
// immutable numeric ID it resolved to (Astra 8). A name that matches several
// public catalog images (one per architecture) is kept as a name so the
// provider can pick the one matching the server type; imagesArePrivate has
// already established that such a name cannot select a private image.
func pinImageRef(ref imageRef, objs []map[string]any) *policyError {
	if len(objs) != 1 {
		return nil
	}
	id, ok, err := extractOptionalPositiveInt(objs[0], "id")
	if err != nil || !ok {
		return invalidUpstreamResource("image", "id")
	}
	ref.parent[ref.key] = json.Number(strconv.FormatInt(id, 10))
	return nil
}

// verifyImageInScope enforces F1 / Astra 1 for server create and rebuild:
//   - public system or app images (type in {"system","app"} with no bound_to / created_from) are allowed;
//   - snapshot images must carry a granted ownership label;
//   - backup images must have their source server (bound_to / created_from.id) in scope;
//   - the reference is rewritten in the forwarded body to the resolved immutable numeric ID.
func (r *scopeResolver) verifyImageInScope(
	ctx context.Context,
	ref imageRef,
	granted []LabelRequirement,
) *policyError {
	objs, pErr := r.resolveImageRef(ctx, ref)
	if pErr != nil {
		return pErr
	}
	private, pErr := imagesArePrivate(ref, objs)
	if pErr != nil {
		return pErr
	}
	if private {
		if pErr := r.checkPrivateImageInScope(ctx, objs[0], granted); pErr != nil {
			return pErr
		}
	}
	return pinImageRef(ref, objs)
}

// imageIsPrivate reports whether obj is a project image holding disk contents
// (snapshot or backup) rather than a public system or app image.
func imageIsPrivate(obj map[string]any) (bool, *policyError) {
	imgType, hasType, err := extractOptionalString(obj, "type")
	if err != nil || !hasType {
		return false, &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialCrossResourceDenied,
			message: "image missing valid type",
		}
	}
	switch imgType {
	case "system", "app":
		// Public catalog images must not be bound to or created from a project server.
		if _, hasBound, err := extractOptionalPositiveInt(obj, "bound_to"); err != nil || hasBound {
			return false, &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialCrossResourceDenied,
				message: "image unexpectedly bound to a server",
			}
		}
		if rawCF, ok := obj["created_from"]; ok && rawCF != nil {
			return false, &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialCrossResourceDenied,
				message: "image unexpectedly created from a server",
			}
		}
		return false, nil
	case "snapshot", "backup":
		return true, nil
	default:
		return false, &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialCrossResourceDenied,
			refused: true,
			message: fmt.Sprintf("unsupported image type %q", imgType),
		}
	}
}

// checkPrivateImageInScope requires a snapshot to carry a granted label and a
// backup to come from an in-scope server.
func (r *scopeResolver) checkPrivateImageInScope(
	ctx context.Context,
	obj map[string]any,
	granted []LabelRequirement,
) *policyError {
	imgType, _, _ := extractOptionalString(obj, "type")
	switch imgType {
	case "snapshot":
		labels, err := extractLabelsMap(obj["labels"])
		if err != nil {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  auditlog.DenialPreflightInvalidLabels,
				message: "upstream snapshot image returned invalid labels",
			}
		}
		if !labelsMatchGranted(labels, granted) {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialCrossResourceDenied,
				message: "referenced snapshot image is outside grant scope",
			}
		}
		return nil

	case "backup":
		boundID, hasBound, err := extractOptionalPositiveInt(obj, "bound_to")
		if err != nil {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  auditlog.DenialPreflightInvalidResource,
				message: "upstream backup image returned invalid bound_to",
			}
		}
		var createdFromID int64
		var hasCreatedFrom bool
		if rawCF, ok := obj["created_from"]; ok && rawCF != nil {
			cfMap, ok := rawCF.(map[string]any)
			if !ok {
				return &policyError{
					status:  http.StatusBadGateway,
					reason:  auditlog.DenialPreflightInvalidResource,
					message: "upstream backup image returned invalid created_from",
				}
			}
			cfID, hasID, err := extractOptionalPositiveInt(cfMap, "id")
			if err != nil || !hasID {
				return &policyError{
					status:  http.StatusBadGateway,
					reason:  auditlog.DenialPreflightInvalidResource,
					message: "upstream backup image created_from missing valid id",
				}
			}
			createdFromID = cfID
			hasCreatedFrom = true
		}
		if !hasBound && !hasCreatedFrom {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialCrossResourceDenied,
				message: "backup image has no verifiable source server",
			}
		}
		if hasBound && hasCreatedFrom && boundID != createdFromID {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  auditlog.DenialPreflightInvalidResource,
				message: "upstream backup image bound_to and created_from disagree",
			}
		}
		srcServerID := boundID
		if !hasBound {
			srcServerID = createdFromID
		}
		if _, pErr := r.verifyIDsInScope(ctx, "server", []int64{srcServerID}, granted); pErr != nil {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialCrossResourceDenied,
				message: fmt.Sprintf("backup source server %d is outside grant scope", srcServerID),
			}
		}
		// If the backup also carries labels with a granted ownership key set to a
		// conflicting value, deny it.
		if rawLbls, ok := obj["labels"]; ok && rawLbls != nil {
			labels, err := extractLabelsMap(rawLbls)
			if err != nil {
				return &policyError{
					status:  http.StatusBadGateway,
					reason:  auditlog.DenialPreflightInvalidLabels,
					message: "upstream backup image returned invalid labels",
				}
			}
			for _, req := range granted {
				if v, exists := labels[req.Key]; exists && v != req.Value {
					return &policyError{
						status:  http.StatusForbidden,
						reason:  auditlog.DenialCrossResourceDenied,
						message: "backup image carries conflicting ownership label",
					}
				}
			}
		}
		return nil

	default:
		return &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialCrossResourceDenied,
			refused: true,
			message: fmt.Sprintf("unsupported image type %q", imgType),
		}
	}
}

func mapUpstreamFetchError(err error, notFoundReason auditlog.DenialCode, notFoundMsg string) *policyError {
	var rateLimitErr *upstreamRateLimitError
	if errors.As(err, &rateLimitErr) {
		return &policyError{
			status:  http.StatusTooManyRequests,
			reason:  auditlog.DenialUpstreamRateLimited,
			message: "Hetzner API rate limit exceeded",
			headers: rateLimitErr.headers,
		}
	}
	if errors.Is(err, errUpstreamNotFound) {
		return &policyError{
			status:  http.StatusForbidden,
			reason:  notFoundReason,
			message: notFoundMsg,
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialGrantEnded,
			message: "access denied",
		}
	}
	if errors.Is(err, ErrResponseBodyTooLarge) {
		return &policyError{
			status:  http.StatusBadGateway,
			reason:  DecisionReasonResponseTooLarge,
			message: ErrResponseBodyTooLarge.Error(),
		}
	}
	return &policyError{
		status:  http.StatusBadGateway,
		reason:  auditlog.DenialPreflightFetchFailed,
		message: "failed to verify target resource scope",
	}
}

// isAllowedLabelKey reports whether key is in the project's agent_label_keys allowlist.
func makeAllowedLabelKeySet(keys []string) map[string]struct{} {
	if len(keys) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		if k = strings.TrimSpace(k); k != "" {
			set[k] = struct{}{}
		}
	}
	return set
}
