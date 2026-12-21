package sshconfig

import (
	"strconv"
	"strings"
)

var unsupportedDirectives = map[string]string{
	"proxyjump":      "ProxyJump",
	"proxycommand":   "ProxyCommand",
	"localforward":   "LocalForward",
	"remoteforward":  "RemoteForward",
	"dynamicforward": "DynamicForward",
	"controlmaster":  "ControlMaster",
	"controlpath":    "ControlPath",
	"controlpersist": "ControlPersist",
	"include":        "Include",
}

func unsupportedDirectiveName(key string) (string, bool) {
	canonical, ok := unsupportedDirectives[strings.ToLower(key)]
	return canonical, ok
}

// Parse parses SSH config text into ImportEntry values without reading disk.
func Parse(content string, homeDir string) []ImportEntry {
	var entries []ImportEntry
	var current *ImportEntry

	flush := func() {
		if current == nil {
			return
		}
		if current.Host == "" {
			current.Host = current.Name
		}
		if current.Port == 0 {
			current.Port = 22
		}
		if current.Warnings == nil {
			current.Warnings = []string{}
		}
		entries = append(entries, *current)
		current = nil
	}

	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		key, val, ok := splitDirective(line)
		if !ok {
			continue
		}

		switch strings.ToLower(key) {
		case "host":
			flush()
			if isWildcardPattern(val) {
				current = nil
				continue
			}
			// If multiple host aliases are on one line, use the first concrete alias.
			fields := strings.Fields(val)
			alias := val
			if len(fields) > 0 {
				alias = fields[0]
			}
			current = &ImportEntry{Name: alias, Importable: true}
		case "match":
			flush()
			current = &ImportEntry{
				Name:       "Match " + val,
				Importable: false,
				Warnings:   []string{"Unsupported directive: Match"},
			}
		case "hostname":
			if current != nil {
				current.Host = val
			}
		case "user":
			if current != nil {
				current.Username = val
			}
		case "port":
			if current != nil {
				if p, err := strconv.Atoi(val); err == nil && p > 0 {
					current.Port = p
				}
			}
		case "identityfile":
			if current != nil && current.IdentityFile == "" {
				current.IdentityFile = expandTilde(val, homeDir)
			}
		default:
			if current != nil {
				if canonical, unsupported := unsupportedDirectiveName(key); unsupported {
					current.Warnings = append(current.Warnings, "Unsupported directive: "+canonical)
				}
			}
		}
	}
	flush()

	return entries
}

func splitDirective(line string) (string, string, bool) {
	// Handle both "Key Value" and "Key=Value"
	idx := strings.IndexAny(line, " \t=")
	if idx <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(line[:idx])
	rest := strings.TrimSpace(strings.TrimPrefix(line[idx:], "="))
	rest = stripInlineComment(rest)
	if key == "" || rest == "" {
		return "", "", false
	}
	// Strip surrounding quotes if present
	if len(rest) >= 2 && ((rest[0] == '"' && rest[len(rest)-1] == '"') || (rest[0] == '\'' && rest[len(rest)-1] == '\'')) {
		rest = rest[1 : len(rest)-1]
	}
	return key, rest, true
}

func isWildcardPattern(pattern string) bool {
	return strings.ContainsAny(pattern, "*?!")
}

func stripInlineComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '#' {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

func expandTilde(path, homeDir string) string {
	if homeDir == "" {
		return path
	}
	if path == "~" {
		return homeDir
	}
	if after, ok := strings.CutPrefix(path, "~/"); ok {
		return strings.TrimRight(homeDir, "/") + "/" + after
	}
	return path
}
