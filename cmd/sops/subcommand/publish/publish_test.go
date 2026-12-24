package publish

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/cmd/sops/common"
	"github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	"github.com/getsops/sops/v3/stores/yaml"
)

// The rules of a recreation_rule decide which values are encrypted in the published file.
// Each of the rules below leaves username readable and encrypts password.
func TestRunAppliesRecreationRule(t *testing.T) {
	identity, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	recipient := identity.Recipient().String()
	t.Setenv(sopsage.SopsAgeKeyEnv, identity.String())

	var body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		body = string(data)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"bucket":"bucket","name":"secrets.yaml"}`)
	}))
	defer server.Close()
	t.Setenv("STORAGE_EMULATOR_HOST", server.URL)

	store := yaml.NewStore(&config.YAMLStoreConfig{})
	keyServices := []keyservice.KeyServiceClient{keyservice.NewLocalClient()}

	dir := t.TempDir()
	inputPath := filepath.Join(dir, "secrets.yaml")
	branches, err := store.LoadPlainFile([]byte("# public\nusername: alice\n# secret\npassword: hunter2\n"))
	require.NoError(t, err)
	masterKeys, err := sopsage.MasterKeysFromRecipients(recipient)
	require.NoError(t, err)
	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{KeyGroups: []sops.KeyGroup{{masterKeys[0]}}},
	}
	dataKey, errs := tree.GenerateDataKeyWithKeyServices(keyServices)
	require.Empty(t, errs)
	require.NoError(t, common.EncryptTree(common.EncryptTreeOpts{Tree: &tree, Cipher: aes.NewCipher(), DataKey: dataKey}))
	encrypted, err := store.EmitEncryptedFile(tree)
	require.NoError(t, err)
	require.NotContains(t, string(encrypted), "alice")
	require.NoError(t, os.WriteFile(inputPath, encrypted, 0600))

	for _, rule := range []string{
		"unencrypted_regex: ^username$",
		"encrypted_regex: ^password$",
		"unencrypted_comment_regex: public",
		"encrypted_comment_regex: secret",
	} {
		t.Run(rule, func(t *testing.T) {
			configPath := filepath.Join(dir, ".sops.yaml")
			require.NoError(t, os.WriteFile(configPath, []byte(fmt.Sprintf(`destination_rules:
  - gcs_bucket: bucket
    recreation_rule:
      age: %s
      mac_only_encrypted: true
      %s
`, recipient, rule)), 0600))

			body = ""
			require.NoError(t, Run(Opts{
				Cipher:      aes.NewCipher(),
				ConfigPath:  configPath,
				InputPath:   inputPath,
				InputStore:  store,
				KeyServices: keyServices,
			}))

			assert.Contains(t, body, "username: alice")
			assert.Contains(t, body, "password: ENC[")
			assert.Contains(t, body, rule)
			assert.Contains(t, body, "mac_only_encrypted: true")
		})
	}
}
