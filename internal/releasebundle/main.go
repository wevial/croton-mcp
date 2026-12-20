// Command releasebundle packages the four tagged croton-mcp builds into one
// MCPB bundle and writes the matching MCP Registry server.json beside it.
//
//	go run ./internal/releasebundle -tag vX.Y.Z -dist dist -license LICENSE
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	repository   = "https://github.com/wevial/croton-mcp"
	registryName = "io.github.wevial/croton-mcp"
	serverSchema = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
	title        = "Croton: unofficial Proton Mail MCP server"
	description  = "Unofficial MCP server for Proton Mail through a local, logged-in Proton Mail Bridge."
	launcherPath = "server/croton-mcp"
	listingName  = "server.json"
)

// The launcher picks one of these by uname; Windows is not built.
var targets = []string{"linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64"}

// Semantic versions only: MCPB and the registry both reject anything else.
var tagPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` +
	`(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?$`)

//go:embed launcher.sh
var launcher []byte

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "releasebundle: %v\n", err)
		os.Exit(1)
	}
}

func run(arguments []string) error {
	flags := flag.NewFlagSet("releasebundle", flag.ContinueOnError)
	tag := flags.String("tag", "", "release tag, vX.Y.Z or vX.Y.Z-prerelease")
	dist := flags.String("dist", "", "directory holding the four builds; receives the bundle and server.json")
	license := flags.String("license", "LICENSE", "license file to bundle")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 || *dist == "" {
		return errors.New("usage: releasebundle -tag vX.Y.Z -dist <dir> [-license <file>]")
	}
	if !tagPattern.MatchString(*tag) {
		return errors.New("tag must be vX.Y.Z or vX.Y.Z-prerelease")
	}
	version := strings.TrimPrefix(*tag, "v")

	manifest, err := json.MarshalIndent(bundleManifest(*tag, version), "", "  ")
	if err != nil {
		return err
	}
	licenseText, err := readRegular(*license)
	if err != nil {
		return fmt.Errorf("license: %w", err)
	}
	entries := []entry{
		{"manifest.json", append(manifest, '\n'), 0o644},
		{"LICENSE", licenseText, 0o644},
		{launcherPath, launcher, 0o755},
	}
	for _, target := range targets {
		build, err := readRegular(filepath.Join(*dist, "croton-mcp-"+*tag+"-"+target))
		if err != nil {
			return fmt.Errorf("%s build: %w", target, err)
		}
		entries = append(entries, entry{launcherPath + "-" + target, build, 0o755})
	}

	bundle, err := archive(entries)
	if err != nil {
		return err
	}
	asset := "croton-mcp-" + *tag + ".mcpb"
	sum := sha256.Sum256(bundle)
	listing, err := json.MarshalIndent(serverListing(*tag, version, asset, hex.EncodeToString(sum[:])), "", "  ")
	if err != nil {
		return err
	}

	if err := create(filepath.Join(*dist, asset), bundle); err != nil {
		return err
	}
	return create(filepath.Join(*dist, listingName), append(listing, '\n'))
}

type entry struct {
	name string
	data []byte
	mode os.FileMode
}

// archive stores entries in order with fixed times, so a tag's bytes depend
// only on its inputs.
func archive(entries []entry) ([]byte, error) {
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, e := range entries {
		header := &zip.FileHeader{Name: e.name, Method: zip.Deflate, Modified: time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)}
		header.SetMode(e.mode)
		f, err := w.CreateHeader(header)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(e.data); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func readRegular(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, fmt.Errorf("%s is not a non-empty regular file", filepath.Base(path))
	}
	return os.ReadFile(path)
}

// create never replaces an existing asset.
func create(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

type manifest struct {
	ManifestVersion string            `json:"manifest_version"`
	Name            string            `json:"name"`
	DisplayName     string            `json:"display_name"`
	Version         string            `json:"version"`
	Description     string            `json:"description"`
	LongDescription string            `json:"long_description"`
	Author          person            `json:"author"`
	Repository      sourceRepository  `json:"repository"`
	Homepage        string            `json:"homepage"`
	Documentation   string            `json:"documentation"`
	Support         string            `json:"support"`
	License         string            `json:"license"`
	Server          bundleServer      `json:"server"`
	Compatibility   compatibility     `json:"compatibility"`
	UserConfig      map[string]option `json:"user_config"`
}

type person struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

type sourceRepository struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type bundleServer struct {
	Type       string    `json:"type"`
	EntryPoint string    `json:"entry_point"`
	MCPConfig  mcpConfig `json:"mcp_config"`
}

type mcpConfig struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

type compatibility struct {
	Platforms []string `json:"platforms"`
}

type option struct {
	Type        string `json:"type"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Required    bool   `json:"required"`
}

func bundleManifest(tag, version string) manifest {
	return manifest{
		ManifestVersion: "0.3",
		Name:            "croton-mcp",
		DisplayName:     title,
		Version:         version,
		Description:     description,
		LongDescription: "Croton reads and, unless its configuration sets `writes.enabled` to false, writes your Proton Mail through " +
			"Proton Mail Bridge on this computer. It needs Linux or macOS on amd64 or arm64, Bridge running and logged in, " +
			"and an existing Croton configuration file that you wrote and trust, with Bridge's certificate pinned and a " +
			"credential helper you own; see the documentation. `croton-mcp setup`, run from a release binary, writes one with writes off. " +
			"Croton is not affiliated with or endorsed by Proton AG.",
		Author:        person{Name: "wevial", URL: "https://github.com/wevial"},
		Repository:    sourceRepository{Type: "git", URL: repository + ".git"},
		Homepage:      repository,
		Documentation: repository + "/blob/" + tag + "/docs/RELEASE.md#install-the-mcpb-bundle",
		Support:       repository + "/issues",
		License:       "Apache-2.0",
		Server: bundleServer{
			Type:       "binary",
			EntryPoint: launcherPath,
			MCPConfig: mcpConfig{
				Command: "${__dirname}/" + launcherPath,
				Args:    []string{"--config", "${user_config.config_file}"},
			},
		},
		Compatibility: compatibility{Platforms: []string{"darwin", "linux"}},
		UserConfig: map[string]option{
			"config_file": {
				Type:        "file",
				Title:       "Croton configuration file",
				Description: "Your existing Croton configuration, such as ~/.config/croton/mail.json.",
				Required:    true,
			},
		},
	}
}

type listing struct {
	Schema      string           `json:"$schema"`
	Name        string           `json:"name"`
	Title       string           `json:"title"`
	Description string           `json:"description"`
	Repository  listedRepository `json:"repository"`
	Version     string           `json:"version"`
	Packages    []listedPackage  `json:"packages"`
}

type listedRepository struct {
	URL    string `json:"url"`
	Source string `json:"source"`
}

type listedPackage struct {
	RegistryType string    `json:"registryType"`
	Identifier   string    `json:"identifier"`
	FileSHA256   string    `json:"fileSha256"`
	Transport    transport `json:"transport"`
}

type transport struct {
	Type string `json:"type"`
}

func serverListing(tag, version, asset, sum string) listing {
	return listing{
		Schema:      serverSchema,
		Name:        registryName,
		Title:       title,
		Description: description,
		Repository:  listedRepository{URL: repository, Source: "github"},
		Version:     version,
		Packages: []listedPackage{{
			RegistryType: "mcpb",
			Identifier:   repository + "/releases/download/" + tag + "/" + asset,
			FileSHA256:   sum,
			Transport:    transport{Type: "stdio"},
		}},
	}
}
