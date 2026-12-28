package pdbmux

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

const (
	roleStoragePrefix = "role/"
	maxLabelLength    = 256
	// minTokenTTL leaves at least a whole second of lease after the lease
	// duration is truncated to seconds.
	minTokenTTL = 2 * time.Second
)

// The scope validation below mirrors pdbmux's validateMint (admin.go) and
// certname check (auth.go), so a role pdbmux would refuse is rejected at write
// instead of at mint. Backend names are only checked by pdbmux.
var (
	knownOperations   = []string{"ca-clean", "clean", "deactivate", "delete"}
	cleanOperations   = []string{"ca-clean", "clean"}
	certnameRE        = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$`)
	certnamePatternRE = regexp.MustCompile(`^[a-z0-9._*?\[\]\\!^-]+$`)
)

type pdbmuxRole struct {
	Operations       []string      `json:"operations"`
	Backends         []string      `json:"backends"`
	CertnamePatterns []string      `json:"certname_patterns"`
	Label            string        `json:"label,omitempty"`
	TTL              time.Duration `json:"ttl"`
	MaxTTL           time.Duration `json:"max_ttl"`
}

func (r *pdbmuxRole) toResponseData() map[string]interface{} {
	return map[string]interface{}{
		"operations":        r.Operations,
		"backends":          r.Backends,
		"certname_patterns": r.CertnamePatterns,
		"label":             r.Label,
		"ttl":               int64(r.TTL.Seconds()),
		"max_ttl":           int64(r.MaxTTL.Seconds()),
	}
}

// normaliseSet trims, de-duplicates and sorts in; it fails when the result is
// empty or any entry fails valid.
func normaliseSet(field string, in []string, valid func(string) error) ([]string, error) {
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			return nil, fmt.Errorf("%s must not contain empty entries", field)
		}
		if err := valid(v); err != nil {
			return nil, err
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s must not be empty", field)
	}
	slices.Sort(out)
	return out, nil
}

func validateOperations(in []string) ([]string, error) {
	return normaliseSet("operations", in, func(op string) error {
		if !slices.Contains(knownOperations, op) {
			return fmt.Errorf("unknown operation %q: operations must be a subset of %s", op, strings.Join(knownOperations, ", "))
		}
		return nil
	})
}

func validateBackends(in []string) ([]string, error) {
	return normaliseSet("backends", in, func(string) error { return nil })
}

func validateCertnamePatterns(in []string) ([]string, error) {
	lowered := make([]string, len(in))
	for i, p := range in {
		lowered[i] = strings.ToLower(p)
	}
	return normaliseSet("certname_patterns", lowered, func(p string) error {
		if !certnamePatternRE.MatchString(p) {
			return fmt.Errorf(`certname pattern %q may only contain a-z, 0-9, '.', '_', '-' and the glob characters *?[]\!^`, p)
		}
		if _, err := path.Match(p, ""); err != nil {
			return fmt.Errorf("certname pattern %q is not a valid glob", p)
		}
		return nil
	})
}

func validCertname(name string) bool {
	return certnameRE.MatchString(name) && !strings.Contains(name, "..")
}

// cleanSafePattern reports whether p is narrow enough to carry ca-clean or
// clean: a literal certname, or a glob whose text after the last
// metacharacter is a literal domain of at least two labels (".example.com").
func cleanSafePattern(p string) bool {
	last := strings.LastIndexAny(p, `*?[]\`)
	if last < 0 {
		return validCertname(p)
	}
	suffix, ok := strings.CutPrefix(p[last+1:], ".")
	if !ok {
		return false
	}
	labels := strings.Split(suffix, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !validCertname(l) {
			return false
		}
	}
	return true
}

func validateLabel(label string) (string, error) {
	label = strings.TrimSpace(label)
	if len(label) > maxLabelLength || strings.ContainsFunc(label, unicode.IsControl) {
		return "", fmt.Errorf("label must be at most %d bytes with no control characters", maxLabelLength)
	}
	return label, nil
}

func (r *pdbmuxRole) validate(maxTokenTTL time.Duration) error {
	if len(r.Operations) == 0 {
		return errors.New("operations must be a non-empty subset of " + strings.Join(knownOperations, ", "))
	}
	if len(r.Backends) == 0 {
		return errors.New("backends must be a non-empty list of pdbmux backend names")
	}
	if len(r.CertnamePatterns) == 0 {
		return errors.New("certname_patterns must be a non-empty list of globs")
	}
	if slices.ContainsFunc(r.Operations, func(op string) bool { return slices.Contains(cleanOperations, op) }) {
		for _, p := range r.CertnamePatterns {
			if !cleanSafePattern(p) {
				return fmt.Errorf("certname pattern %q is too broad for ca-clean/clean: each pattern must be a literal certname or end in a literal domain of at least two labels (e.g. *.example.com)", p)
			}
		}
	}
	if r.TTL <= 0 {
		return errors.New("ttl is required and must be greater than zero")
	}
	if r.TTL < minTokenTTL {
		return fmt.Errorf("ttl must be at least %s", minTokenTTL)
	}
	if r.MaxTTL < 0 {
		return errors.New("max_ttl must not be negative")
	}
	if r.MaxTTL != 0 && r.TTL > r.MaxTTL {
		return errors.New("ttl must not be greater than max_ttl")
	}
	if r.TTL > maxTokenTTL {
		return fmt.Errorf("ttl must not exceed the configured max_token_ttl (%s)", maxTokenTTL)
	}
	if r.MaxTTL > maxTokenTTL {
		return fmt.Errorf("max_ttl must not exceed the configured max_token_ttl (%s)", maxTokenTTL)
	}
	return nil
}

func pathRole(b *pdbmuxBackend) *framework.Path {
	return &framework.Path{
		Pattern: "roles/" + framework.GenericNameRegex("name"),
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: "pdbmux",
			OperationSuffix: "role",
		},
		Fields: map[string]*framework.FieldSchema{
			"name": {
				Type:        framework.TypeLowerCaseString,
				Description: "Name of the role.",
				Required:    true,
			},
			"operations": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Comma-separated subset of deactivate, delete, ca-clean, clean a minted token may perform.",
				Required:    true,
			},
			"backends": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Comma-separated pdbmux backend names a minted token may act on.",
				Required:    true,
			},
			"certname_patterns": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Comma-separated certname globs a minted token may act on. Lower-cased on write.",
				Required:    true,
			},
			"label": {
				Type:        framework.TypeString,
				Description: "Default label recorded on minted tokens. Empty generates vault-<role>-<random>.",
			},
			"ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "Lease TTL for tokens minted from this role, sent to pdbmux as ttl_seconds. Required; at least 2s and at most the config's max_token_ttl.",
				Required:    true,
			},
			"max_ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "Upper bound on ttl. Must not exceed the config's max_token_ttl. Leases are not renewable.",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.pathRoleRead,
			},
			logical.CreateOperation: &framework.PathOperation{
				Callback: b.pathRoleWrite,
			},
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.pathRoleWrite,
			},
			logical.DeleteOperation: &framework.PathOperation{
				Callback: b.pathRoleDelete,
			},
		},
		ExistenceCheck:  b.pathRoleExistenceCheck,
		HelpSynopsis:    "Manage roles that constrain minted pdbmux tokens.",
		HelpDescription: "Roles define the operations, backends, certname patterns and TTLs applied to tokens issued from creds/<name>.",
	}
}

func pathRolesList(b *pdbmuxBackend) *framework.Path {
	return &framework.Path{
		Pattern: "roles/?$",
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: "pdbmux",
			OperationSuffix: "roles",
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ListOperation: &framework.PathOperation{
				Callback: b.pathRolesList,
			},
		},
		HelpSynopsis:    "List the configured roles.",
		HelpDescription: "List the roles configured on this pdbmux backend.",
	}
}

func (b *pdbmuxBackend) pathRoleExistenceCheck(ctx context.Context, req *logical.Request, data *framework.FieldData) (bool, error) {
	role, err := b.getRole(ctx, req.Storage, data.Get("name").(string))
	if err != nil {
		return false, err
	}
	return role != nil, nil
}

func (b *pdbmuxBackend) pathRolesList(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	entries, err := req.Storage.List(ctx, roleStoragePrefix)
	if err != nil {
		return nil, err
	}
	return logical.ListResponse(entries), nil
}

func (b *pdbmuxBackend) pathRoleRead(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	role, err := b.getRole(ctx, req.Storage, data.Get("name").(string))
	if err != nil {
		return nil, err
	}
	if role == nil {
		return nil, nil
	}
	return &logical.Response{Data: role.toResponseData()}, nil
}

func (b *pdbmuxBackend) pathRoleWrite(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	name := data.Get("name").(string)
	if name == "" {
		return logical.ErrorResponse("role name is required"), nil
	}

	role, err := b.getRole(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if role == nil {
		role = &pdbmuxRole{}
	}

	if v, ok := data.GetOk("operations"); ok {
		if role.Operations, err = validateOperations(v.([]string)); err != nil {
			return logical.ErrorResponse(err.Error()), nil
		}
	}
	if v, ok := data.GetOk("backends"); ok {
		if role.Backends, err = validateBackends(v.([]string)); err != nil {
			return logical.ErrorResponse(err.Error()), nil
		}
	}
	if v, ok := data.GetOk("certname_patterns"); ok {
		if role.CertnamePatterns, err = validateCertnamePatterns(v.([]string)); err != nil {
			return logical.ErrorResponse(err.Error()), nil
		}
	}
	if v, ok := data.GetOk("label"); ok {
		if role.Label, err = validateLabel(v.(string)); err != nil {
			return logical.ErrorResponse(err.Error()), nil
		}
	}
	if v, ok := data.GetOk("ttl"); ok {
		role.TTL = time.Duration(v.(int)) * time.Second
	}
	if v, ok := data.GetOk("max_ttl"); ok {
		role.MaxTTL = time.Duration(v.(int)) * time.Second
	}

	config, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if err := role.validate(config.maxTokenTTL()); err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	if err := setRole(ctx, req.Storage, name, role); err != nil {
		return nil, err
	}
	return nil, nil
}

func (b *pdbmuxBackend) pathRoleDelete(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	if err := req.Storage.Delete(ctx, roleStoragePrefix+data.Get("name").(string)); err != nil {
		return nil, fmt.Errorf("error deleting pdbmux role: %w", err)
	}
	return nil, nil
}

func (b *pdbmuxBackend) getRole(ctx context.Context, s logical.Storage, name string) (*pdbmuxRole, error) {
	if name == "" {
		return nil, fmt.Errorf("missing role name")
	}
	entry, err := s.Get(ctx, roleStoragePrefix+name)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, nil
	}
	role := &pdbmuxRole{}
	if err := entry.DecodeJSON(role); err != nil {
		return nil, err
	}
	return role, nil
}

func setRole(ctx context.Context, s logical.Storage, name string, role *pdbmuxRole) error {
	entry, err := logical.StorageEntryJSON(roleStoragePrefix+name, role)
	if err != nil {
		return err
	}
	if entry == nil {
		return fmt.Errorf("failed to create storage entry for role %q", name)
	}
	return s.Put(ctx, entry)
}
