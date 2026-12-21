package sshconfig

// ImportEntry represents a parsed host entry from an SSH config file.
type ImportEntry struct {
	Name         string   `json:"name"`
	Host         string   `json:"host"`
	Port         int      `json:"port"`
	Username     string   `json:"username"`
	IdentityFile string   `json:"identityFile"`
	Importable   bool     `json:"importable"`
	Warnings     []string `json:"warnings"`
}
