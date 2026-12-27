package main

// Row is one line of licenses.txt.
type Row struct {
	Module string
	Path   string
	// IDs are the SPDX identifiers the file grants; nil for `-`.
	IDs    []string
	SHA256 string
	Line   int
}

// ParseTable parses licenses.txt.
func ParseTable(data []byte) ([]Row, error) {
	return nil, nil
}
