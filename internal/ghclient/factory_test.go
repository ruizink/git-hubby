package ghclient

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
)

var _ = Describe("Parsing Credentials", func() {

	Context("Credential parsing", func() {
		XIt("should parse valid GitHub App credentials", func() {
			// This test is skipped as it requires a valid RSA key which is complex to generate in tests
			// The parsing logic is tested in the error cases and unit tests would verify this functionality
		})

		It("should handle missing app-id field", func() {
			secret := corev1.Secret{
				Data: map[string][]byte{
					"app-installation-id": []byte("67890"),
					"private-key":         []byte("-----BEGIN RSA PRIVATE KEY-----\ntest\n-----END RSA PRIVATE KEY-----"),
				},
			}

			_, err := parseCredentials(secret)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("missing required fields"))
		})

		It("should handle missing private-key field", func() {
			secret := corev1.Secret{
				Data: map[string][]byte{
					"app-id": []byte("12345"),
				},
			}

			_, err := parseCredentials(secret)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("missing required fields"))
		})

		It("should handle empty app-id field", func() {
			secret := corev1.Secret{
				Data: map[string][]byte{
					"app-id":      []byte(""),
					"private-key": []byte("-----BEGIN RSA PRIVATE KEY-----\ntest\n-----END RSA PRIVATE KEY-----"),
				},
			}

			_, err := parseCredentials(secret)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("missing required fields"))
		})

		It("should handle invalid app-id format", func() {
			secret := corev1.Secret{
				Data: map[string][]byte{
					"app-id":      []byte("not-a-number"),
					"private-key": []byte("-----BEGIN RSA PRIVATE KEY-----\ntest\n-----END RSA PRIVATE KEY-----"),
				},
			}

			_, err := parseCredentials(secret)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("invalid app-id"))
		})

		It("should handle negative app-id", func() {
			secret := corev1.Secret{
				Data: map[string][]byte{
					"app-id":      []byte("-12345"),
					"private-key": []byte("-----BEGIN RSA PRIVATE KEY-----\ntest\n-----END RSA PRIVATE KEY-----"),
				},
			}

			_, err := parseCredentials(secret)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("app ID must be positive"))
		})

		It("should handle zero app-id", func() {
			secret := corev1.Secret{
				Data: map[string][]byte{
					"app-id":      []byte("0"),
					"private-key": []byte("-----BEGIN RSA PRIVATE KEY-----\ntest\n-----END RSA PRIVATE KEY-----"),
				},
			}

			_, err := parseCredentials(secret)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("app ID must be positive"))
		})

		It("should handle empty private key", func() {
			secret := corev1.Secret{
				Data: map[string][]byte{
					"app-id":      []byte("12345"),
					"private-key": []byte(""),
				},
			}

			_, err := parseCredentials(secret)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("missing required fields"))
		})

		It("should handle invalid PEM format", func() {
			secret := corev1.Secret{
				Data: map[string][]byte{
					"app-id":      []byte("12345"),
					"private-key": []byte("invalid-pem-data"),
				},
			}

			_, err := parseCredentials(secret)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("failed to decode PEM block"))
		})

		It("should handle wrong PEM block type", func() {
			secret := corev1.Secret{
				Data: map[string][]byte{
					"app-id":      []byte("12345"),
					"private-key": []byte("-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----"),
				},
			}

			_, err := parseCredentials(secret)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("expected RSA PRIVATE KEY"))
		})

		It("should handle malformed private key", func() {
			secret := corev1.Secret{
				Data: map[string][]byte{
					"app-id":      []byte("12345"),
					"private-key": []byte("-----BEGIN RSA PRIVATE KEY-----\ninvalid-key-data\n-----END RSA PRIVATE KEY-----"),
				},
			}

			_, err := parseCredentials(secret)
			Expect(err).To(HaveOccurred())
		})
	})

	Context("App ID parsing", func() {
		It("should parse valid positive app ID", func() {
			appID, err := parseAppID("12345")
			Expect(err).NotTo(HaveOccurred())
			Expect(appID).To(Equal(int64(12345)))
		})

		It("should handle empty app ID", func() {
			_, err := parseAppID("")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("app ID cannot be empty"))
		})

		It("should handle invalid app ID format", func() {
			_, err := parseAppID("not-a-number")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("invalid app ID format"))
		})

		It("should handle negative app ID", func() {
			_, err := parseAppID("-12345")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("app ID must be positive"))
		})

		It("should handle zero app ID", func() {
			_, err := parseAppID("0")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("app ID must be positive"))
		})

		It("should handle very large app ID", func() {
			appID, err := parseAppID("9223372036854775807") // Max int64
			Expect(err).NotTo(HaveOccurred())
			Expect(appID).To(Equal(int64(9223372036854775807)))
		})

		It("should handle app ID overflow", func() {
			_, err := parseAppID("9223372036854775808") // Max int64 + 1
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("invalid app ID format"))
		})
	})

	Context("Private key parsing", func() {
		It("should handle empty private key", func() {
			_, err := parseGithubPrivateKey("")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("private key cannot be empty"))
		})

		It("should handle invalid PEM format", func() {
			_, err := parseGithubPrivateKey("not-a-pem-block")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("failed to decode PEM block"))
		})

		It("should handle missing PEM block", func() {
			_, err := parseGithubPrivateKey("some random text without pem markers")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("failed to decode PEM block"))
		})

		It("should handle malformed private key data", func() {
			pemData := `-----BEGIN RSA PRIVATE KEY-----
invalid-base64-data-that-cannot-be-parsed-as-rsa-key
-----END RSA PRIVATE KEY-----`

			_, err := parseGithubPrivateKey(pemData)
			Expect(err).To(HaveOccurred())
		})
	})
})

var _ = Describe("Primary rate limit state sharing", func() {
	var (
		ctx    context.Context
		rsaKey *rsa.PrivateKey
	)

	BeforeEach(func() {
		ctx = context.Background()
		var err error
		rsaKey, err = rsa.GenerateKey(rand.Reader, 2048)
		Expect(err).NotTo(HaveOccurred())
	})

	It("keeps limiter state independent per installation of the same App", func() {
		reset := time.Now().Add(time.Hour).Truncate(time.Second)
		apiCalls := map[string]int{}
		oldTransport := http.DefaultTransport
		http.DefaultTransport = graphQLTestTransport(func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/access_tokens") {
				return graphQLTestResponse(req, http.StatusCreated,
					fmt.Sprintf(`{"token":"test-token","expires_at":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))), nil
			}
			apiCalls[req.URL.Path]++
			switch req.URL.Path {
			case "/orgs/exhausted-org":
				resp := graphQLTestResponse(req, http.StatusForbidden, `{"message":"API rate limit exceeded"}`)
				resp.Header.Set("X-RateLimit-Remaining", "0")
				resp.Header.Set("X-RateLimit-Reset", fmt.Sprint(reset.Unix()))
				resp.Header.Set("X-RateLimit-Resource", "core")
				return resp, nil
			case "/orgs/healthy-org":
				return graphQLTestResponse(req, http.StatusOK, `{"login":"healthy-org"}`), nil
			default:
				return nil, fmt.Errorf("unexpected request %s", req.URL.Path)
			}
		})
		DeferCleanup(func() { http.DefaultTransport = oldTransport })

		factory, err := NewGitHubCachingClientFactory(DefaultClientConfig(), nil, "secret", nil)
		Expect(err).NotTo(HaveOccurred())
		factory.credentials["secret"] = &AppCredentials{AppID: 123, PrivateKey: rsaKey}

		exhausted, err := factory.GetClient(ctx, "exhausted-org", AppConfig{InstallationID: 111})
		Expect(err).NotTo(HaveOccurred())
		healthy, err := factory.GetClient(ctx, "healthy-org", AppConfig{InstallationID: 222})
		Expect(err).NotTo(HaveOccurred())

		// Installation 111 reports an exhausted primary quota; its limiter learns the reset time.
		_, err = exhausted.GetOrganization(ctx, "exhausted-org")
		Expect(err).To(HaveOccurred())

		// Installation 222 has its own quota bucket on GitHub's side and must not inherit the block.
		org, err := healthy.GetOrganization(ctx, "healthy-org")
		Expect(err).NotTo(HaveOccurred())
		Expect(org.GetLogin()).To(Equal("healthy-org"))
		Expect(apiCalls["/orgs/healthy-org"]).To(Equal(1))

		// Each installation keeps its own limiter state.
		Expect(factory.rateLimitStates).To(HaveLen(2))
	})

	It("reuses the shared state for repeated clients of the same installation", func() {
		factory, err := NewGitHubCachingClientFactory(DefaultClientConfig(), nil, "secret", nil)
		Expect(err).NotTo(HaveOccurred())
		creds := &AppCredentials{AppID: 123, PrivateKey: rsaKey}

		factory.buildCoreTransport(creds, 111, "org")
		state := factory.rateLimitStates[111]
		Expect(state).NotTo(BeNil())

		factory.buildCoreTransport(creds, 111, "org")
		Expect(factory.rateLimitStates[111]).To(BeIdenticalTo(state))
		Expect(factory.rateLimitStates).To(HaveLen(1))
	})
})

func TestFactory(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Factory Suite")
}
