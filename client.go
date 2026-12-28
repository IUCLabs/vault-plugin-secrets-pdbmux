package pdbmux

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var errBackendNotConfigured = errors.New("pdbmux backend not configured: write connection details to config/ first")

const (
	defaultHTTPTimeout = 30 * time.Second
	maxErrorBodyBytes  = 512
)

type pdbmuxClient struct {
	baseURL    string
	adminToken string
	httpClient *http.Client
}

func newClient(config *pdbmuxConfig) (*pdbmuxClient, error) {
	if config == nil {
		return nil, errors.New("pdbmux client configuration is nil")
	}
	baseURL, err := validateBaseURL(config.BaseURL, config.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	if config.AdminToken == "" {
		return nil, errors.New("admin_token is required")
	}

	timeout := defaultHTTPTimeout
	if config.RequestTimeoutSeconds > 0 {
		timeout = time.Duration(config.RequestTimeoutSeconds) * time.Second
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	if config.CACert != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(config.CACert)) {
			return nil, errors.New("ca_cert is not a valid PEM certificate bundle")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool}
	}

	return &pdbmuxClient{
		baseURL:    baseURL,
		adminToken: config.AdminToken,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func validateBaseURL(raw string, allowInsecureHTTP bool) (string, error) {
	if raw == "" {
		return "", errors.New("base_url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("base_url is not a valid URL: %w", err)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowInsecureHTTP {
			return "", errors.New("base_url must use https (set allow_insecure_http=true to permit http)")
		}
	default:
		return "", fmt.Errorf("base_url scheme must be https, got %q", u.Scheme)
	}
	if u.Host == "" {
		return "", errors.New("base_url must include a host")
	}
	return strings.TrimRight(raw, "/"), nil
}

// apiError is a non-2xx answer from pdbmux.
type apiError struct {
	Method, Path string
	StatusCode   int
	Body         string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("pdbmux %s %s returned %d: %s", e.Method, e.Path, e.StatusCode, e.Body)
}

// mintTokenRequest mirrors pdbmux's adminMintRequest exactly: pdbmux rejects
// unknown fields.
type mintTokenRequest struct {
	Subject          string   `json:"subject"`
	Operations       []string `json:"operations"`
	Backends         []string `json:"backends"`
	CertnamePatterns []string `json:"certname_patterns"`
	Label            string   `json:"label"`
	TTLSeconds       int64    `json:"ttl_seconds"`
}

type mintTokenResponse struct {
	ID        string     `json:"id"`
	Token     string     `json:"token"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func (c *pdbmuxClient) MintToken(ctx context.Context, req mintTokenRequest) (*mintTokenResponse, error) {
	var out mintTokenResponse
	if err := c.do(ctx, http.MethodPost, "/api/admin/tokens", req, &out); err != nil {
		return nil, err
	}
	if out.Token == "" {
		return nil, errors.New("pdbmux returned an empty token")
	}
	if out.ID == "" {
		return nil, errors.New("pdbmux returned an empty token id")
	}
	return &out, nil
}

// RevokeToken is idempotent on the pdbmux side: an unknown or already revoked
// id still answers 204.
func (c *pdbmuxClient) RevokeToken(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("id is required to revoke")
	}
	return c.do(ctx, http.MethodDelete, "/api/admin/tokens/"+url.PathEscape(id), nil, nil)
}

func (c *pdbmuxClient) do(ctx context.Context, method, path string, payload, out interface{}) error {
	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("encoding request body: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.adminToken)
	req.Header.Set("Accept", "application/json")
	if bodyReader != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("calling pdbmux %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &apiError{Method: method, Path: path, StatusCode: resp.StatusCode, Body: truncateBody(respBody)}
	}

	if out == nil {
		return nil
	}
	if err := json.Unmarshal(respBody, out); err != nil {
		return fmt.Errorf("decoding pdbmux response: %w", err)
	}
	return nil
}

func truncateBody(body []byte) string {
	if len(body) > maxErrorBodyBytes {
		body = append(body[:maxErrorBodyBytes:maxErrorBodyBytes], "..."...)
	}
	return strings.ToValidUTF8(strings.TrimSpace(string(body)), "")
}
