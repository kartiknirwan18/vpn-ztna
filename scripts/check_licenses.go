//go:build ignore

// Command check_licenses verifies that no linked Go module dependency uses a
// copyleft or restricted license (GPL, AGPL, LGPL, SSPL).
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type goModule struct {
	Path string `json:"Path"`
	Main bool   `json:"Main"`
	Dir  string `json:"Dir"`
}

type goPackage struct {
	Module *goModule `json:"Module"`
}

var forbiddenPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{name: "AGPL", re: regexp.MustCompile(`(?i)\b(GNU\s+AFFERO\s+GENERAL\s+PUBLIC\s+LICENSE|AGPL[- ]?[123]|SPDX-License-Identifier:\s*AGPL)`)},
	{name: "GPL", re: regexp.MustCompile(`(?i)\b(GNU\s+GENERAL\s+PUBLIC\s+LICENSE|GPL[- ]?[23]\b|SPDX-License-Identifier:\s*GPL)`)},
	{name: "LGPL", re: regexp.MustCompile(`(?i)\b(GNU\s+LESSER\s+GENERAL\s+PUBLIC\s+LICENSE|LGPL[- ]?[23]|SPDX-License-Identifier:\s*LGPL)`)},
	{name: "SSPL", re: regexp.MustCompile(`(?i)\b(SERVER\s+SIDE\s+PUBLIC\s+LICENSE|SSPL[- ]?1|SPDX-License-Identifier:\s*SSPL)`)},
}

func main() {
	cmd := exec.Command("go", "list", "-deps", "-json", "./...")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		fmt.Fprintf(os.Stderr, "check_licenses: go list failed: %v\n%s\n", err, stderr.String())
		os.Exit(1)
	}

	seen := make(map[string]goModule)
	dec := json.NewDecoder(bytes.NewReader(out))
	for dec.More() {
		var pkg goPackage
		if err := dec.Decode(&pkg); err != nil {
			fmt.Fprintf(os.Stderr, "check_licenses: decode package: %v\n", err)
			os.Exit(1)
		}
		if pkg.Module == nil || pkg.Module.Main || pkg.Module.Dir == "" {
			continue
		}
		seen[pkg.Module.Path] = *pkg.Module
	}

	paths := make([]string, 0, len(seen))
	for p := range seen {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var violations []string
	for _, p := range paths {
		m := seen[p]
		if hit, lic := inspectModuleDir(m.Dir); hit {
			violations = append(violations, fmt.Sprintf("%s (%s)", m.Path, lic))
		}
	}

	if len(violations) > 0 {
		fmt.Fprintf(os.Stderr, "check_licenses: forbidden license detected in %d module(s):\n", len(violations))
		for _, v := range violations {
			fmt.Fprintf(os.Stderr, "  - %s\n", v)
		}
		os.Exit(1)
	}
	fmt.Printf("check_licenses: %d linked dependencies verified (no GPL/AGPL/LGPL/SSPL)\n", len(paths))
}

func inspectModuleDir(dir string) (bool, string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, ""
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		upper := strings.ToUpper(entry.Name())
		if !strings.HasPrefix(upper, "LICENSE") && !strings.HasPrefix(upper, "COPYING") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		head := string(data)
		if len(head) > 2048 {
			head = head[:2048]
		}
		if isPermissiveHeader(head) {
			continue
		}
		for _, pat := range forbiddenPatterns {
			if pat.re.MatchString(head) {
				return true, pat.name
			}
		}
	}
	return false, ""
}

func isPermissiveHeader(head string) bool {
	lower := strings.ToLower(head)
	permissive := []string{
		"mit license",
		"the mit license",
		"permission is hereby granted, free of charge",
		"apache license",
		"redistribution and use in source and binary forms",
		"isc license",
		"mozilla public license",
		"creative commons",
		"the unlicense",
	}
	for _, p := range permissive {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}
