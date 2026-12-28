// Copyright (C) 2025 l3montree UG (haftungsbeschraenkt)
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package config

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path"
	"strings"

	toto "github.com/in-toto/in-toto-golang/in_toto"

	"github.com/l3montree-dev/devguard/normalize"
	"github.com/l3montree-dev/devguard/pkg/devguard"
	"github.com/l3montree-dev/devguard/services"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/pkg/errors"
	"github.com/spf13/viper"
	"github.com/zalando/go-keyring"
	"gopkg.in/yaml.v3"
)

type baseConfig struct {
	// will be set internally...
	ConfigFilePath string

	CI        bool   `json:"ci" mapstructure:"ci"`
	Token     string `json:"token" mapstructure:"token"`
	AssetName string `json:"assetName" mapstructure:"assetName"`
	APIURL    string `json:"apiUrl" mapstructure:"apiUrl"`

	Image          string `json:"image" mapstructure:"image"`
	Path           string `json:"path" mapstructure:"path"`
	SBOMPath       string `json:"sbomPath" mapstructure:"sbomPath"`
	SBOMOutputPath string `json:"sbomOutputPath" mapstructure:"sbomOutputPath"`
	FailOnRisk     string `json:"failOnRisk" mapstructure:"failOnRisk"`
	FailOnCVSS     string `json:"failOnCVSS" mapstructure:"failOnCVSS"`
	WebUI          string `json:"webUI" mapstructure:"webUI"`

	IsDirScan bool `json:"dir" mapstructure:"dir"`

	Username string `json:"username" mapstructure:"username"`
	Password string `json:"password" mapstructure:"password"`
	Registry string `json:"registry" mapstructure:"registry"`

	ScannerID     string `json:"scannerId" mapstructure:"scannerID"`
	Ref           string `json:"ref" mapstructure:"ref"`
	DefaultBranch string `json:"defaultRef" mapstructure:"defaultRef"`
	IsTag         bool   `json:"isTag" mapstructure:"isTag"`
	ArtifactName  string `json:"artifactName" mapstructure:"artifactName"`
	Origin        string `json:"origin" mapstructure:"origin"`
	OutputPath    string `json:"outputPath" mapstructure:"outputPath"`
	Format        string `json:"format" mapstructure:"format"`

	Timeout                    int  `json:"timeout" mapstructure:"timeout"`
	IgnoreExternalReferences   bool `json:"ignoreExternalReferences" mapstructure:"ignoreExternalReferences"`
	IgnoreUpstreamAttestations bool `json:"ignoreUpstreamAttestations" mapstructure:"ignoreUpstreamAttestations"`

	Offline bool   `json:"offline" mapstructure:"offline"`
	NoWrite bool   `json:"noWrite" mapstructure:"noWrite"`
	Output  string `json:"output" mapstructure:"output"`

	ImagePath       string `json:"imagePath" mapstructure:"imagePath"`
	ImagePathSuffix string `json:"imageSuffix" mapstructure:"imageSuffix"`
	UpstreamVersion string `json:"upstreamVersion" mapstructure:"upstreamVersion"`
	Architecture    string `json:"architecture" mapstructure:"architecture"`
	ImageVariant    string `json:"imageVariant" mapstructure:"imageVariant"`

	UpstreamPURL []string `json:"upstreamPURL" mapstructure:"upstreamPURL"`
	UpstreamVCS  []string `json:"upstreamVCS" mapstructure:"upstreamVCS"`
}

type InTotoConfig struct {
	Step      string   `mapstructure:"step"`
	Materials []string `mapstructure:"materials"`
	Products  []string `mapstructure:"products"`
	Ignore    []string `mapstructure:"ignore"`

	SupplyChainID          string `mapstructure:"supplyChainId"`
	GenerateSlsaProvenance bool   `mapstructure:"generateSlsaProvenance"`

	LayoutKeyPath string `mapstructure:"layoutKey"`

	Key       toto.Key
	LayoutKey toto.Key

	Disabled bool
}

type AttestationConfig struct {
	PredicateType string `mapstructure:"predicateType"`
}

var RuntimeBaseConfig baseConfig
var RuntimeInTotoConfig InTotoConfig
var RuntimeAttestationConfig AttestationConfig

// RuntimeExtraArgs holds args passed after a "--" separator on the command line, to be
// forwarded verbatim to the underlying scanner binary (trivy, semgrep, checkov, gitleaks).
var RuntimeExtraArgs []string

func ParseBaseConfig(runningCMD string) error {
	err := viper.Unmarshal(&RuntimeBaseConfig)
	if err != nil {
		return err
	}

	if RuntimeBaseConfig.APIURL != "" {
		RuntimeBaseConfig.APIURL = sanitizeAPIURL(RuntimeBaseConfig.APIURL)
	}

	if RuntimeBaseConfig.Path != "" {
		if err := isValidPathList(RuntimeBaseConfig.Path); err != nil {
			return fmt.Errorf("invalid --path: %w", err)
		}
	}

	if RuntimeBaseConfig.Ref == "" || RuntimeBaseConfig.DefaultBranch == "" {
		gitVersionInfo, err := utils.GetAssetVersionInfo(RuntimeBaseConfig.Path)
		if err != nil {
			slog.Debug("could not get git version info")
		}
		if RuntimeBaseConfig.Ref == "" {
			// check if we have a git version info
			if err == nil {
				RuntimeBaseConfig.Ref = gitVersionInfo.BranchOrTag
			} else {
				// if we don't have a git version info, we use the current time as ref
				slog.Debug("could not get git version info, using current 'main' as ref")
				RuntimeBaseConfig.Ref = "main"
			}
		}

		if RuntimeBaseConfig.DefaultBranch == "" {
			// check if we have a git version info
			if gitVersionInfo.DefaultBranch != nil {
				RuntimeBaseConfig.DefaultBranch = *gitVersionInfo.DefaultBranch
			} else {
				// if we don't have a git version info, we use the current time as default ref
				slog.Debug("could not get git default ref. Not updating anything default branch information")
			}
		}
	}

	if RuntimeBaseConfig.AssetName != "" {
		// normalize the asset name. We allow two different formats.
		RuntimeBaseConfig.AssetName, err = normalize.AssetName(RuntimeBaseConfig.AssetName)
		if err != nil {
			return fmt.Errorf("invalid --assetName: %w", err)
		}
	}

	if RuntimeBaseConfig.Token == "" && !utils.RunsInCI() {
		if token, err := GetTokenFromKeyring(RuntimeBaseConfig.APIURL, RuntimeBaseConfig.AssetName); err == nil {
			RuntimeBaseConfig.Token = token
		}
	}

	if RuntimeBaseConfig.ArtifactName == "" {
		RuntimeBaseConfig.ArtifactName = normalize.ArtifactPurl(runningCMD, RuntimeBaseConfig.AssetName)
	}

	if RuntimeBaseConfig.Timeout <= 0 {
		RuntimeBaseConfig.Timeout = 300
	}
	return nil
}

func StoreTokenInKeyring(apiURL, assetName, token string) error {
	return keyring.Set("devguard/"+apiURL+"/"+assetName, "token", token)
}

func GetTokenFromKeyring(apiURL, assetName string) (string, error) {
	return keyring.Get("devguard/"+apiURL+"/"+assetName, "token")
}

func tokenToInTotoKey(token string) (toto.Key, error) {
	privKey, _, err := services.HexTokenToECDSA(token)
	if err != nil {
		return toto.Key{}, err
	}
	privKeyBytes, err := x509.MarshalECPrivateKey(&privKey)
	if err != nil {
		return toto.Key{}, err
	}

	// encode to pem
	b := pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: privKeyBytes,
	})

	// create new reader
	reader := bytes.NewReader(b)

	var key toto.Key
	err = key.LoadKeyReader(reader, "ecdsa-sha2-nistp521", []string{"sha256"})
	if err != nil {
		return toto.Key{}, errors.Wrap(err, "failed to load key")
	}

	return key, nil
}
func ParseAttestationConfig() {
	err := viper.Unmarshal(&RuntimeAttestationConfig)
	if err != nil {
		panic(err)
	}

}

func ParseInTotoConfig() {
	err := viper.Unmarshal(&RuntimeInTotoConfig)
	if err != nil {
		panic(err)
	}
	if RuntimeBaseConfig.Token == "" && utils.RunsInCI() {
		// we cannot use in toto
		RuntimeInTotoConfig.Disabled = true
		slog.Debug("no token provided, disabling in-toto functionality")
		return
	}

	RuntimeInTotoConfig.Key, err = tokenToInTotoKey(RuntimeBaseConfig.Token)
	if err != nil {
		panic(err)
	}

	if RuntimeInTotoConfig.LayoutKeyPath != "" {
		var layoutKey toto.Key
		err = layoutKey.LoadKey(RuntimeInTotoConfig.LayoutKeyPath, "ecdsa-sha2-nistp256", []string{"sha256"})
		if err != nil {
			panic(err)
		}
	}
}

func SetXAssetHeaders(req *http.Request) {
	req.Header.Set("X-Asset-Name", RuntimeBaseConfig.AssetName)
	req.Header.Set("X-Asset-Ref", RuntimeBaseConfig.Ref)

	if RuntimeBaseConfig.IsTag {
		req.Header.Set("X-Tag", "1")
	} else {
		req.Header.Set("X-Tag", "0")
	}

	if RuntimeBaseConfig.DefaultBranch != "" {
		req.Header.Set("X-Asset-Default-Branch", RuntimeBaseConfig.DefaultBranch)
	}
}

func getSlugsFromAssetName(assetName string) (string, string, string, error) {
	// split the asset name
	assetParts := strings.Split(assetName, "/")
	if len(assetParts) == 5 {
		// the user probably provided the full url
		// check if projects and assets is part of the asset parts - if so, remove them
		// <organization>/projects/<project>/assets/<asset>
		if assetParts[1] == "projects" && assetParts[3] == "assets" {
			assetParts = []string{assetParts[0], assetParts[2], assetParts[4]}
		}
	}
	if len(assetParts) != 3 {
		return "", "", "", fmt.Errorf("invalid asset name: %s", assetName)
	}
	return assetParts[0], assetParts[1], assetParts[2], nil
}

func GetAndWriteConfigFile(ctx context.Context, configFileName string, assetName string) (string, func(), error) {
	configContent, err := GetConfigFile(ctx, configFileName, assetName)
	if err != nil {
		return "", nil, err
	}
	// sanitize the config (https://github.com/l3montree-dev/devguard/security/advisories/GHSA-pr5r-qq8m-ppjq)
	configContent, err = sanitizeConfig(configFileName, configContent)
	if err != nil {
		return "", nil, err
	}
	dir, cleanup, err := utils.CreatePrivateTempDir("config")
	if err != nil {
		return "", nil, err
	}
	filePath := path.Join(dir, configFileName)
	// write the config to a file
	err = os.WriteFile(filePath, []byte(configContent), 0600)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	return filePath, cleanup, nil
}

var unsecureCheckovConfigProperties = []string{
	"external-checks-git",
	"external-checks-dir",
}

var unsecureTrivyConfigProperties = []string{
	"template",
}

// sanitizeConfig implements https://github.com/l3montree-dev/devguard/security/advisories/GHSA-pr5r-qq8m-ppjq
func sanitizeConfig(configFileName string, configContent string) (string, error) {
	var unsecureProperties []string
	switch configFileName {
	case ".checkov.yml", "checkov-config.yaml":
		unsecureProperties = unsecureCheckovConfigProperties
	case "trivy.yaml":
		unsecureProperties = unsecureTrivyConfigProperties
	default:
		return configContent, nil
	}

	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(configContent), &parsed); err != nil {
		return "", fmt.Errorf("could not parse config file %s for sanitization: %w", configFileName, err)
	}
	if parsed == nil {
		return configContent, nil
	}

	removeUnsecureProperties(parsed, unsecureProperties)

	sanitized, err := yaml.Marshal(parsed)
	if err != nil {
		return "", fmt.Errorf("could not re-marshal sanitized config file %s: %w", configFileName, err)
	}
	return string(sanitized), nil
}

func removeUnsecureProperties(node any, unsecureProperties []string) {
	switch v := node.(type) {
	case map[string]any:
		for key, val := range v {
			isUnsecure := false
			for _, unsecureProperty := range unsecureProperties {
				if strings.Contains(key, unsecureProperty) {
					isUnsecure = true
					break
				}
			}
			if isUnsecure {
				slog.Warn("removing unsecure config property", "key", key)
				delete(v, key)
				continue
			}
			removeUnsecureProperties(val, unsecureProperties)
		}
	case []any:
		for _, item := range v {
			removeUnsecureProperties(item, unsecureProperties)
		}
	}
}

func GetConfigFile(ctx context.Context, configID string, assetName string) (string, error) {
	// get the organization, project and asset slug from the asset name
	org, project, asset, err := getSlugsFromAssetName(assetName)
	if err != nil {
		return "", err
	}

	// download the config file from the server
	req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%s/api/v1/organizations/%s/projects/%s/assets/%s/config-files/%s/", RuntimeBaseConfig.APIURL, org, project, asset, configID), nil)
	if err != nil {
		return "", errors.Wrap(err, "could not create request")
	}
	SetXAssetHeaders(req)

	client, err := devguard.NewHTTPClient(RuntimeBaseConfig.Token, RuntimeBaseConfig.APIURL)
	if err != nil {
		return "", errors.Wrap(err, "could not create HTTP client")
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", errors.Wrap(err, "could not send request")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("could not get config file: %w", devguard.NewAPIError(resp))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", errors.Wrap(err, "could not read response body")
	}

	bodyStr := strings.TrimSpace(string(body))
	if bodyStr == "" {
		return "", fmt.Errorf("config file is empty")
	}

	return bodyStr, nil
}
